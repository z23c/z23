/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zprofile/zprofile.h"

static bool name_char(char c)
{
    if (c >= 'a' && c <= 'z')
        return true;
    if (c >= 'A' && c <= 'Z')
        return true;
    if (c >= '0' && c <= '9')
        return true;
    if (c == '_' || c == '.' || c == '-' || c == ':')
        return true;
    return false;
}

static bool name_ok(const char *name)
{
    size_t i;
    if (!name || name[0] == '\0')
        return false;
    for (i = 0; name[i] != '\0'; i++) {
        if (!name_char(name[i]))
            return false;
        if (i + 1u >= ZPROF_NAME_CAP)
            return false;
    }
    return true;
}

static void name_copy(char *dst, const char *src)
{
    size_t i = 0;
    while (src[i] != '\0' && i + 1u < ZPROF_NAME_CAP) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static bool name_eq(const char *a, const char *b)
{
    size_t i = 0;
    while (a[i] != '\0' && a[i] == b[i])
        i++;
    return a[i] == b[i];
}

void zprof_init(struct zprof_ctx *ctx)
{
    uint32_t i;
    if (!ctx)
        return;
    for (i = 0; i < ZPROF_SCOPE_CAP; i++)
        ctx->scopes[i].calls = 0;
    ctx->scope_count = 0;
    ctx->depth = 0;
    ctx->frame_count = 0;
    ctx->frame_next = 0;
    ctx->event_count = 0;
    ctx->event_next = 0;
}

static uint32_t scope_find(const struct zprof_ctx *ctx, const char *name)
{
    uint32_t i;
    for (i = 0; i < ctx->scope_count; i++) {
        if (name_eq(ctx->scopes[i].name, name))
            return i;
    }
    return ZPROF_NO_PARENT;
}

static uint32_t scope_add(struct zprof_ctx *ctx, const char *name,
                          uint32_t parent, uint32_t depth)
{
    struct zprof_scope *scope;
    if (ctx->scope_count >= ZPROF_SCOPE_CAP)
        return ZPROF_NO_PARENT;
    scope = &ctx->scopes[ctx->scope_count];
    name_copy(scope->name, name);
    scope->parent = parent;
    scope->depth = depth;
    scope->calls = 0;
    scope->total_ns = 0;
    scope->min_ns = 0;
    scope->max_ns = 0;
    ctx->scope_count++;
    return ctx->scope_count - 1u;
}

uint32_t zprof_begin_scope(struct zprof_ctx *ctx, const char *name,
                           uint64_t now_ns)
{
    uint32_t id;
    if (!ctx || !name_ok(name))
        return ZPROF_NO_PARENT;
    if (ctx->depth >= ZPROF_STACK_CAP)
        return ZPROF_NO_PARENT;
    id = scope_find(ctx, name);
    if (id == ZPROF_NO_PARENT) {
        uint32_t parent = ZPROF_NO_PARENT;
        if (ctx->depth > 0)
            parent = ctx->stack[ctx->depth - 1u];
        id = scope_add(ctx, name, parent, ctx->depth);
    }
    if (id == ZPROF_NO_PARENT)
        return ZPROF_NO_PARENT;
    ctx->stack[ctx->depth] = id;
    ctx->stack_t0[ctx->depth] = now_ns;
    ctx->stack_depth[ctx->depth] = ctx->depth;
    ctx->depth++;
    return id;
}

static void event_push(struct zprof_ctx *ctx, uint32_t id, uint32_t depth,
                       uint64_t start_ns, uint64_t dur_ns)
{
    struct zprof_event *event = &ctx->events[ctx->event_next];
    event->scope_id = id;
    event->depth = depth;
    event->start_ns = start_ns;
    event->dur_ns = dur_ns;
    ctx->event_next++;
    if (ctx->event_next >= ZPROF_EVENT_CAP)
        ctx->event_next = 0;
    if (ctx->event_count < ZPROF_EVENT_CAP)
        ctx->event_count++;
}

static bool scope_add_time(struct zprof_scope *scope, uint64_t dur)
{
    if (scope->calls == UINT64_MAX)
        return false;
    if (scope->total_ns > UINT64_MAX - dur)
        return false;
    if (scope->calls == 0 || dur < scope->min_ns)
        scope->min_ns = dur;
    if (dur > scope->max_ns)
        scope->max_ns = dur;
    scope->total_ns += dur;
    scope->calls++;
    return true;
}

bool zprof_end_scope(struct zprof_ctx *ctx, uint64_t now_ns)
{
    uint32_t slot;
    uint32_t id;
    uint64_t start_ns;
    uint64_t dur;
    struct zprof_scope *scope;
    if (!ctx || ctx->depth == 0)
        return false;
    slot = ctx->depth - 1u;
    start_ns = ctx->stack_t0[slot];
    if (now_ns < start_ns)
        return false;
    id = ctx->stack[slot];
    scope = &ctx->scopes[id];
    dur = now_ns - start_ns;
    if (!scope_add_time(scope, dur))
        return false;
    event_push(ctx, id, ctx->stack_depth[slot], start_ns, dur);
    ctx->depth = slot;
    return true;
}

uint32_t zprof_scope_count(const struct zprof_ctx *ctx)
{
    if (!ctx)
        return 0;
    return ctx->scope_count;
}

const struct zprof_scope *zprof_scope_at(const struct zprof_ctx *ctx,
                                         uint32_t index)
{
    if (!ctx || index >= ctx->scope_count)
        return 0;
    return &ctx->scopes[index];
}

uint64_t zprof_scope_avg_ns(const struct zprof_scope *scope)
{
    if (!scope || scope->calls == 0)
        return 0;
    return scope->total_ns / scope->calls;
}

bool zprof_frame_push(struct zprof_ctx *ctx, uint64_t frame_ns)
{
    if (!ctx)
        return false;
    ctx->frames[ctx->frame_next] = frame_ns;
    ctx->frame_next++;
    if (ctx->frame_next >= ZPROF_FRAME_CAP)
        ctx->frame_next = 0;
    if (ctx->frame_count < ZPROF_FRAME_CAP)
        ctx->frame_count++;
    return true;
}

static uint64_t frame_at(const struct zprof_ctx *ctx, uint32_t i)
{
    uint32_t start = 0;
    if (ctx->frame_count == ZPROF_FRAME_CAP)
        start = ctx->frame_next;
    return ctx->frames[(start + i) % ZPROF_FRAME_CAP];
}

static void sort_u64(uint64_t *values, uint32_t n)
{
    uint32_t i;
    for (i = 1; i < n; i++) {
        uint64_t key = values[i];
        uint32_t j = i;
        while (j > 0 && values[j - 1u] > key) {
            values[j] = values[j - 1u];
            j--;
        }
        values[j] = key;
    }
}

static uint32_t rank_index(uint32_t n, uint32_t pct)
{
    uint64_t rank;
    if (n == 0)
        return 0;
    rank = ((uint64_t)pct * (uint64_t)n + 99u) / 100u;
    if (rank < 1u)
        rank = 1u;
    if (rank > n)
        rank = n;
    return (uint32_t)rank - 1u;
}

static uint32_t low1_fps(const uint64_t *sorted, uint32_t n)
{
    uint32_t k;
    uint32_t i;
    uint64_t sum = 0;
    uint64_t mean;
    if (n == 0)
        return 0;
    k = (n + 99u) / 100u;
    if (k < 1u)
        k = 1u;
    for (i = n - k; i < n; i++) {
        if (sum > UINT64_MAX - sorted[i])
            return 0;
        sum += sorted[i];
    }
    mean = sum / k;
    if (mean == 0)
        return 0;
    if (mean > 1000000000ull)
        return (uint32_t)(1000000000ull / mean);
    {
        uint64_t fps = 1000000000ull / mean;
        if (fps > UINT32_MAX)
            return UINT32_MAX;
        return (uint32_t)fps;
    }
}

bool zprof_frame_stats(const struct zprof_ctx *ctx, uint64_t *scratch,
                       uint32_t scratch_n, struct zprof_frame_stats *out)
{
    uint32_t n;
    uint32_t i;
    if (!ctx || !scratch || !out)
        return false;
    n = ctx->frame_count;
    if (n == 0 || scratch_n < n)
        return false;
    for (i = 0; i < n; i++)
        scratch[i] = frame_at(ctx, i);
    sort_u64(scratch, n);
    out->n = n;
    out->p50_ns = scratch[rank_index(n, 50u)];
    out->p95_ns = scratch[rank_index(n, 95u)];
    out->p99_ns = scratch[rank_index(n, 99u)];
    out->max_ns = scratch[n - 1u];
    out->low1_fps = low1_fps(scratch, n);
    return true;
}

void zprof_mem_init(struct zprof_mem_track *track)
{
    if (!track)
        return;
    track->tag_count = 0;
    track->live = 0;
    track->peak = 0;
}

uint32_t zprof_mem_tag(struct zprof_mem_track *track, const char *name,
                       uint64_t budget)
{
    struct zprof_mem_tag *tag;
    if (!track || !name_ok(name))
        return ZPROF_NO_PARENT;
    if (track->tag_count >= ZPROF_TAG_CAP)
        return ZPROF_NO_PARENT;
    tag = &track->tags[track->tag_count];
    name_copy(tag->name, name);
    tag->live = 0;
    tag->peak = 0;
    tag->alloc_count = 0;
    tag->free_count = 0;
    tag->budget = budget;
    tag->breach = false;
    track->tag_count++;
    return track->tag_count - 1u;
}

static void note_peak(struct zprof_mem_track *track, struct zprof_mem_tag *tag)
{
    if (tag->live > tag->peak)
        tag->peak = tag->live;
    if (track->live > track->peak)
        track->peak = track->live;
    if (tag->budget > 0 && tag->live > tag->budget)
        tag->breach = true;
}

bool zprof_mem_alloc(struct zprof_mem_track *track, uint32_t tag_id,
                     uint64_t bytes)
{
    struct zprof_mem_tag *tag;
    if (!track || tag_id >= track->tag_count)
        return false;
    tag = &track->tags[tag_id];
    if (bytes > UINT64_MAX - tag->live)
        return false;
    if (bytes > UINT64_MAX - track->live)
        return false;
    if (tag->alloc_count == UINT64_MAX)
        return false;
    tag->live += bytes;
    track->live += bytes;
    tag->alloc_count++;
    note_peak(track, tag);
    return true;
}

bool zprof_mem_free(struct zprof_mem_track *track, uint32_t tag_id,
                    uint64_t bytes)
{
    struct zprof_mem_tag *tag;
    if (!track || tag_id >= track->tag_count)
        return false;
    tag = &track->tags[tag_id];
    if (bytes > tag->live || bytes > track->live)
        return false;
    if (tag->free_count == UINT64_MAX)
        return false;
    tag->live -= bytes;
    track->live -= bytes;
    tag->free_count++;
    return true;
}

struct zprof_out {
    char *buf;
    size_t cap;
    size_t n;
    bool overflow;
};

static void wr_ch(struct zprof_out *out, char c)
{
    if (out->overflow)
        return;
    if (out->n + 1u >= out->cap) {
        out->overflow = true;
        return;
    }
    out->buf[out->n] = c;
    out->n++;
}

static void wr_lit(struct zprof_out *out, const char *text)
{
    size_t i = 0;
    while (text[i] != '\0') {
        wr_ch(out, text[i]);
        i++;
    }
}

static void wr_u64(struct zprof_out *out, uint64_t value)
{
    char tmp[20];
    uint32_t n = 0;
    if (value == 0) {
        wr_ch(out, '0');
        return;
    }
    while (value > 0 && n < 20u) {
        tmp[n] = (char)('0' + (value % 10u));
        n++;
        value /= 10u;
    }
    while (n > 0) {
        n--;
        wr_ch(out, tmp[n]);
    }
}

static const struct zprof_event *event_at(const struct zprof_ctx *ctx,
                                          uint32_t i)
{
    uint32_t start = 0;
    if (ctx->event_count == ZPROF_EVENT_CAP)
        start = ctx->event_next;
    return &ctx->events[(start + i) % ZPROF_EVENT_CAP];
}

static void write_event(struct zprof_out *out, const struct zprof_ctx *ctx,
                        const struct zprof_event *event)
{
    const char *name = "scope";
    if (event->scope_id < ctx->scope_count)
        name = ctx->scopes[event->scope_id].name;
    wr_lit(out, "{\"name\":\"");
    wr_lit(out, name);
    wr_lit(out, "\",\"cat\":\"zprof\",\"ph\":\"X\",\"ts\":");
    wr_u64(out, event->start_ns / 1000u);
    wr_lit(out, ",\"dur\":");
    wr_u64(out, event->dur_ns / 1000u);
    wr_lit(out, ",\"pid\":1,\"tid\":1}");
}

size_t zprof_export_trace_json(const struct zprof_ctx *ctx, char *buf,
                               size_t cap)
{
    struct zprof_out out;
    uint32_t i;
    if (!ctx || !buf || cap == 0)
        return 0;
    out.buf = buf;
    out.cap = cap;
    out.n = 0;
    out.overflow = false;
    wr_ch(&out, '[');
    for (i = 0; i < ctx->event_count; i++) {
        if (i > 0)
            wr_ch(&out, ',');
        write_event(&out, ctx, event_at(ctx, i));
    }
    wr_ch(&out, ']');
    if (out.overflow || out.n >= cap) {
        buf[0] = '\0';
        return 0;
    }
    buf[out.n] = '\0';
    return out.n;
}
