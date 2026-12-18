/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Distance and velocity predictive streaming. Integer arithmetic only: with
 * components bounded by ZCOOK_COORD_LIMIT every squared distance and dot
 * product fits in int64_t.
 */
#include "zcook_internal.h"
#include <string.h>

struct rank {
    uint32_t tier;
    uint32_t id;
    int64_t predicted;
    int64_t camera;
};

static bool in_range(int64_t v)
{
    return v >= -ZCOOK_COORD_LIMIT && v <= ZCOOK_COORD_LIMIT;
}

static bool vec_ok(struct zcook_vec3 v)
{
    return in_range(v.x) && in_range(v.y) && in_range(v.z);
}

static int32_t predict(int32_t pos, int32_t velocity, uint32_t ticks)
{
    int64_t v = pos + (int64_t)velocity * ticks;
    if (v > ZCOOK_COORD_LIMIT)
        return ZCOOK_COORD_LIMIT;
    return v < -ZCOOK_COORD_LIMIT ? -ZCOOK_COORD_LIMIT : (int32_t)v;
}

static int64_t dist2(struct zcook_vec3 a, struct zcook_vec3 b)
{
    int64_t x = (int64_t)a.x - b.x, y = (int64_t)a.y - b.y, z = (int64_t)a.z - b.z;
    return x * x + y * y + z * z;
}

static int64_t dot_from(struct zcook_vec3 axis, struct zcook_vec3 from, struct zcook_vec3 to)
{
    return axis.x * ((int64_t)to.x - from.x) + axis.y * ((int64_t)to.y - from.y) +
           axis.z * ((int64_t)to.z - from.z);
}

enum zcook_status zcook_stream_init(struct zcook_stream *stream, uint64_t bytes_per_frame,
                                    uint32_t cancel_radius, uint32_t keep_radius)
{
    if (!stream || !bytes_per_frame || cancel_radius > ZCOOK_COORD_LIMIT ||
        keep_radius > ZCOOK_COORD_LIMIT)
        return ZCOOK_ERR_ARG;
    memset(stream, 0, sizeof *stream);
    stream->max_upload_bytes_per_frame = bytes_per_frame;
    stream->cancel_radius = cancel_radius;
    stream->keep_radius = keep_radius;
    return ZCOOK_OK;
}

static uint32_t find_request(const struct zcook_stream *stream, uint32_t id)
{
    for (uint32_t i = 0; i < stream->count; ++i)
        if (stream->requests[i].asset_id == id)
            return i;
    return stream->count;
}

enum zcook_status zcook_stream_submit(struct zcook_stream *stream, uint32_t asset_id,
                                      enum zcook_tier tier, struct zcook_vec3 pos,
                                      uint64_t total_bytes)
{
    if (!stream || !asset_id || !total_bytes || !vec_ok(pos) ||
        (uint32_t)tier > ZCOOK_TIER_BACKGROUND)
        return ZCOOK_ERR_ARG;
    if (find_request(stream, asset_id) < stream->count)
        return ZCOOK_ERR_DUPLICATE;
    if (stream->count >= ZCOOK_MAX_REQUESTS)
        return ZCOOK_ERR_FULL;
    stream->requests[stream->count++] =
        (struct zcook_request){asset_id, tier, pos, total_bytes, 0};
    return ZCOOK_OK;
}

static void remove_at(struct zcook_stream *stream, uint32_t i)
{
    stream->requests[i] = stream->requests[--stream->count];
    memset(&stream->requests[stream->count], 0, sizeof stream->requests[0]);
}

enum zcook_status zcook_stream_cancel(struct zcook_stream *stream, uint32_t asset_id)
{
    if (!stream)
        return ZCOOK_ERR_ARG;
    uint32_t i = find_request(stream, asset_id);
    if (i == stream->count)
        return ZCOOK_ERR_NOT_FOUND;
    remove_at(stream, i);
    return ZCOOK_OK;
}

static struct zcook_vec3 position_at(const struct zcook_view *view, uint32_t ticks)
{
    return (struct zcook_vec3){predict(view->pos.x, view->velocity.x, ticks),
                               predict(view->pos.y, view->velocity.y, ticks),
                               predict(view->pos.z, view->velocity.z, ticks)};
}

static void sort_ids(uint32_t *ids, uint32_t n)
{
    for (uint32_t i = 1; i < n; ++i) {
        uint32_t id = ids[i], j = i;
        while (j && ids[j - 1] > id) {
            ids[j] = ids[j - 1];
            --j;
        }
        ids[j] = id;
    }
}

/* First tick in [1, ticks] at which this axis sits on the limit, else zero. */
static uint32_t clamp_tick(int32_t pos, int32_t velocity, uint32_t ticks)
{
    if (!velocity)
        return 0;
    int64_t room = velocity > 0 ? (int64_t)ZCOOK_COORD_LIMIT - pos
                                : (int64_t)pos + ZCOOK_COORD_LIMIT;
    int64_t speed = velocity > 0 ? velocity : -(int64_t)velocity;
    int64_t t = (room + speed - 1) / speed;
    return t <= ticks ? (uint32_t)t : 0;
}

/* Over [lo, hi] every axis is linear or constant, so the squared distance is
 * convex and bisection finds its minimum. */
static int64_t piece_dist2(const struct zcook_view *view, struct zcook_vec3 target,
                           uint32_t lo, uint32_t hi)
{
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (dist2(position_at(view, mid + 1), target) >=
            dist2(position_at(view, mid), target))
            hi = mid;
        else
            lo = mid + 1;
    }
    return dist2(position_at(view, lo), target);
}

/* Nearest the predicted path comes to target, sampled at whole ticks. The path
 * bends where an axis reaches the limit, so each straight piece is searched. */
static int64_t path_dist2(const struct zcook_view *view, struct zcook_vec3 target)
{
    uint32_t ticks = view->lookahead_ticks;
    uint32_t cut[4] = {clamp_tick(view->pos.x, view->velocity.x, ticks),
                       clamp_tick(view->pos.y, view->velocity.y, ticks),
                       clamp_tick(view->pos.z, view->velocity.z, ticks), ticks + 1};
    sort_ids(cut, 4);
    int64_t best = dist2(view->pos, target);
    for (uint32_t i = 0, start = 0; i < 4; start = cut[i++]) {
        if (cut[i] <= start)
            continue;
        int64_t d = piece_dist2(view, target, start, cut[i] - 1);
        best = d < best ? d : best;
    }
    return best;
}

/* Out of range of the whole path (which starts at the camera), or behind a
 * camera that is not moving toward it and no longer close. */
static bool unwanted(const struct zcook_stream *stream, const struct zcook_view *view,
                     const struct zcook_request *r)
{
    if (r->tier == ZCOOK_TIER_CRITICAL_PLAYER)
        return false;
    int64_t far2 = (int64_t)stream->cancel_radius * stream->cancel_radius;
    int64_t keep2 = (int64_t)stream->keep_radius * stream->keep_radius;
    if (path_dist2(view, r->pos) > far2)
        return true;
    return dist2(view->pos, r->pos) > keep2 &&
           dot_from(view->forward, view->pos, r->pos) < 0 &&
           dot_from(view->velocity, view->pos, r->pos) <= 0;
}

static void prune(struct zcook_stream *stream, const struct zcook_view *view,
                  struct zcook_frame *out)
{
    for (uint32_t i = stream->count; i-- > 0;) {
        if (!unwanted(stream, view, &stream->requests[i]))
            continue;
        out->cancelled[out->cancel_count++] = stream->requests[i].asset_id;
        remove_at(stream, i);
    }
    sort_ids(out->cancelled, out->cancel_count);
}

static bool before(const struct rank *a, const struct rank *b)
{
    if (a->tier != b->tier)
        return a->tier < b->tier;
    if (a->predicted != b->predicted)
        return a->predicted < b->predicted;
    if (a->camera != b->camera)
        return a->camera < b->camera;
    return a->id < b->id;
}

/* Index of the best request not yet taken; count when none remains. */
static uint32_t best_request(const struct zcook_stream *stream, const struct zcook_view *view,
                             struct zcook_vec3 ahead, const bool *taken)
{
    uint32_t best = stream->count;
    struct rank top = {0};
    for (uint32_t i = 0; i < stream->count; ++i) {
        const struct zcook_request *r = &stream->requests[i];
        if (taken[i])
            continue;
        struct rank now = {r->tier, r->asset_id, dist2(ahead, r->pos),
                           dist2(view->pos, r->pos)};
        if (best == stream->count || before(&now, &top)) {
            best = i;
            top = now;
        }
    }
    return best;
}

static void fill(struct zcook_stream *stream, const struct zcook_view *view,
                 struct zcook_vec3 ahead, struct zcook_frame *out)
{
    bool taken[ZCOOK_MAX_REQUESTS] = {false};
    uint64_t left = stream->max_upload_bytes_per_frame;
    while (left) {
        uint32_t i = best_request(stream, view, ahead, taken);
        if (i == stream->count)
            break;
        struct zcook_request *r = &stream->requests[i];
        uint64_t rest = r->total_bytes - r->sent_bytes;
        uint64_t n = rest < left ? rest : left;
        out->uploads[out->upload_count++] =
            (struct zcook_upload){r->asset_id, r->sent_bytes, n, n == rest};
        r->sent_bytes += n;
        out->bytes += n;
        left -= n;
        taken[i] = true;
    }
    for (uint32_t i = stream->count; i-- > 0;)
        if (stream->requests[i].sent_bytes == stream->requests[i].total_bytes)
            remove_at(stream, i);
}

enum zcook_status zcook_stream_frame(struct zcook_stream *stream,
                                     const struct zcook_view *view,
                                     struct zcook_frame *out)
{
    if (out)
        memset(out, 0, sizeof *out);
    if (!stream || !view || !out || !vec_ok(view->pos) || !vec_ok(view->velocity) ||
        !vec_ok(view->forward) || view->lookahead_ticks > ZCOOK_MAX_LOOKAHEAD_TICKS)
        return ZCOOK_ERR_ARG;
    struct zcook_vec3 ahead = position_at(view, view->lookahead_ticks);
    prune(stream, view, out);
    fill(stream, view, ahead, out);
    return ZCOOK_OK;
}
