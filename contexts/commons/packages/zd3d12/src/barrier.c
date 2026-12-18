/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

#define WRITES (ZD12_ACCESS_TARGET | ZD12_ACCESS_UAV | ZD12_ACCESS_DEPTH_WRITE | ZD12_ACCESS_COPY_DST)
#define SHADERS (ZD12_SYNC_DRAW | ZD12_SYNC_VERTEX | ZD12_SYNC_PIXEL | ZD12_SYNC_COMPUTE | \
                 ZD12_SYNC_RAY | ZD12_SYNC_ALL_SHADING | ZD12_SYNC_NON_PIXEL)

static const uint32_t layout_access[] = {
    [ZD12_LAYOUT_COMMON] = ZD12_ACCESS_SHADER | ZD12_ACCESS_COPY_SRC | ZD12_ACCESS_COPY_DST,
    [ZD12_LAYOUT_READ] = ZD12_ACCESS_SHADER | ZD12_ACCESS_COPY_SRC,
    [ZD12_LAYOUT_TARGET] = ZD12_ACCESS_TARGET,
    [ZD12_LAYOUT_UAV] = ZD12_ACCESS_UAV,
    [ZD12_LAYOUT_DEPTH_WRITE] = ZD12_ACCESS_DEPTH_WRITE | ZD12_ACCESS_DEPTH_READ,
    [ZD12_LAYOUT_DEPTH_READ] = ZD12_ACCESS_DEPTH_READ,
    [ZD12_LAYOUT_SHADER] = ZD12_ACCESS_SHADER,
    [ZD12_LAYOUT_COPY_SRC] = ZD12_ACCESS_COPY_SRC,
    [ZD12_LAYOUT_COPY_DST] = ZD12_ACCESS_COPY_DST
};
static const struct { uint32_t access, sync; } access_sync[] = {
    {ZD12_ACCESS_CONSTANT, SHADERS}, {ZD12_ACCESS_INDEX, ZD12_SYNC_INDEX | ZD12_SYNC_DRAW},
    {ZD12_ACCESS_TARGET, ZD12_SYNC_TARGET | ZD12_SYNC_DRAW}, {ZD12_ACCESS_UAV, SHADERS},
    {ZD12_ACCESS_DEPTH_WRITE, ZD12_SYNC_DEPTH | ZD12_SYNC_DRAW},
    {ZD12_ACCESS_DEPTH_READ, ZD12_SYNC_DEPTH | ZD12_SYNC_DRAW}, {ZD12_ACCESS_SHADER, SHADERS},
    {ZD12_ACCESS_INDIRECT, ZD12_SYNC_INDIRECT},
    {ZD12_ACCESS_COPY_DST, ZD12_SYNC_COPY}, {ZD12_ACCESS_COPY_SRC, ZD12_SYNC_COPY}
};
#define KNOWN_SYNC (ZD12_SYNC_ALL | SHADERS | ZD12_SYNC_INDEX | ZD12_SYNC_DEPTH | \
                    ZD12_SYNC_TARGET | ZD12_SYNC_COPY | ZD12_SYNC_INDIRECT)

static bool sync_valid(zd12_scope s)
{
    if (s.sync & ~KNOWN_SYNC)
        return false;
    if (s.access == ZD12_NO_ACCESS)
        return s.sync == ZD12_SYNC_NONE;
    if (s.access == ZD12_ACCESS_COMMON || !s.sync)
        return false;
    uint32_t writes = s.access & WRITES;
    if (writes && s.access != writes)
        return false;
    if (writes & (writes - 1))
        return false;
    uint32_t remaining = s.access;
    for (size_t i = 0; i < sizeof(access_sync) / sizeof(access_sync[0]); ++i)
        if (s.sync & (access_sync[i].sync | ZD12_SYNC_ALL))
            remaining &= ~access_sync[i].access;
    return remaining == 0;
}

static bool usage_valid(uint32_t kind, zd12_scope s)
{
    if (!sync_valid(s))
        return false;
    if (kind != ZD12_TEXTURE) {
        uint32_t texture_only = ZD12_ACCESS_TARGET | ZD12_ACCESS_DEPTH_WRITE | ZD12_ACCESS_DEPTH_READ;
        return s.layout == ZD12_LAYOUT_UNDEFINED &&
               (kind == ZD12_GLOBAL || !(s.access & texture_only)) && s.access != ZD12_NO_ACCESS;
    }
    if (s.access == ZD12_NO_ACCESS)
        return s.layout == ZD12_LAYOUT_COMMON;
    return s.layout < sizeof(layout_access) / sizeof(layout_access[0]) &&
           (s.access & ~layout_access[s.layout]) == 0;
}

static bool same_scope(zd12_scope a, zd12_scope b)
{
    return a.sync == b.sync && a.access == b.access && a.layout == b.layout &&
           a.initialized == b.initialized;
}

static uint32_t hazard(zd12_scope before, zd12_scope after)
{
    if (before.access & WRITES)
        return (after.access & WRITES) ? ZD12_WAW : ZD12_RAW;
    if (before.access != ZD12_NO_ACCESS && (after.access & WRITES))
        return ZD12_WAR;
    return 0;
}

typedef struct {
    zd12_barrier_stats stats;
    zd12_barrier last, *out;
} batcher;

static bool adjacent(const zd12_barrier *a, const zd12_barrier *b)
{
    return a->pass == b->pass && a->resource == b->resource && a->first + a->count == b->first &&
           a->hazard == b->hazard && a->discard == b->discard &&
           same_scope(a->before, b->before) && same_scope(a->after, b->after);
}

static void emit(batcher *b, zd12_barrier item)
{
    ++b->stats.raw;
    if (b->stats.batches && adjacent(&b->last, &item))
        ++b->last.count;
    else {
        ++b->stats.batches;
        b->last = item;
    }
    if (b->out)
        b->out[b->stats.batches - 1] = b->last;
}

static bool covers(const zd12_use *u, uint32_t resource, uint32_t sub)
{
    return u->resource == resource && sub >= u->first && sub - u->first < u->count;
}

/* A producer must make its writes visible to all following readers of this layout. */
static zd12_scope read_run(const zd12_use *u, size_t remaining, uint32_t sub)
{
    zd12_scope s = u->scope;
    if ((s.access & WRITES) || s.access == ZD12_NO_ACCESS)
        return s;
    for (size_t i = 1; i < remaining; ++i) {
        if (!covers(&u[i], u->resource, sub))
            continue;
        zd12_scope next = u[i].scope;
        if (next.layout != s.layout || (next.access & WRITES) || next.access == ZD12_NO_ACCESS)
            break;
        s.sync |= next.sync;
        s.access |= next.access;
    }
    return s;
}

static zd12_result transition(batcher *b, zd12_scope *state, const zd12_use *u,
                              size_t remaining, uint32_t kind, uint32_t sub)
{
    zd12_scope before = *state;
    zd12_scope after = read_run(u, remaining, sub);
    after.initialized = true;
    if (!before.initialized && !(after.access & WRITES))
        return ZCONTRACT_DENIED;
    if (!before.initialized) {
        before = (zd12_scope){ZD12_SYNC_NONE, ZD12_NO_ACCESS, ZD12_LAYOUT_UNDEFINED, false};
        if (kind != ZD12_TEXTURE) {
            *state = after;
            return ZCONTRACT_OK;
        }
    }
    uint32_t h = hazard(before, after);
    if (h || before.layout != after.layout || (before.access & after.access) != after.access) {
        emit(b, (zd12_barrier){
            u->pass, u->resource, kind, sub, 1, h, !before.initialized, before, after
        });
        *state = after;
    } else {
        state->sync |= after.sync;
    }
    return ZCONTRACT_OK;
}

static bool resource_valid(const zd12_resource *r, size_t count, size_t slots)
{
    size_t end = 0;
    for (size_t i = 0; i < count; ++i) {
        if (r[i].kind > ZD12_BUFFER || !r[i].slots || r[i].first_slot < end ||
            r[i].first_slot > slots || r[i].slots > slots - r[i].first_slot)
            return false;
        if (r[i].kind != ZD12_TEXTURE && r[i].slots != 1)
            return false;
        end = (size_t)r[i].first_slot + r[i].slots;
    }
    return true;
}

static bool use_conflicts(const zd12_use *u, size_t i)
{
    for (size_t j = i; j; --j) {
        const zd12_use *old = &u[j - 1];
        if (old->pass != u[i].pass && old->scope.access != ZD12_NO_ACCESS)
            continue;
        if (old->resource == u[i].resource && old->first < u[i].first + u[i].count &&
            u[i].first < old->first + old->count)
            return true;
    }
    return false;
}

static bool uses_valid(const zd12_resource *r, size_t count, const zd12_use *u, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        if (u[i].resource >= count || !u[i].count || (i && u[i - 1].pass > u[i].pass))
            return false;
        const zd12_resource *resource = &r[u[i].resource];
        if (u[i].first >= resource->slots || u[i].count > resource->slots - u[i].first)
            return false;
        if (!usage_valid(resource->kind, u[i].scope) || use_conflicts(u, i))
            return false;
    }
    return true;
}

static zd12_result solve(const zd12_resource *r, zd12_scope *state,
                         const zd12_use *u, size_t count, batcher *batch)
{
    for (size_t i = 0; i < count; ++i) {
        const zd12_resource *resource = &r[u[i].resource];
        for (uint32_t j = 0; j < u[i].count; ++j) {
            uint32_t sub = u[i].first + j;
            zd12_scope *slot = &state[(size_t)resource->first_slot + sub];
            if (slot->initialized && !usage_valid(resource->kind, *slot))
                return ZCONTRACT_INVALID_ARG;
            zd12_result rc = transition(batch, slot, &u[i], count - i, resource->kind, sub);
            if (rc != ZCONTRACT_OK)
                return rc;
        }
    }
    return ZCONTRACT_OK;
}

static bool valid_state_buffers(const zd12_scope *states, const zd12_scope *scratch, size_t slots)
{
    if (!states || !scratch || slots > SIZE_MAX / sizeof(*states))
        return false;
    uintptr_t a = (uintptr_t)states, b = (uintptr_t)scratch;
    return (a < b ? b - a : a - b) >= slots * sizeof(*states);
}

zd12_result zd12_barrier_plan(const zd12_resource *r, size_t resource_count,
                             zd12_scope *states, zd12_scope *scratch, size_t slots,
                             const zd12_use *uses, size_t count, zd12_barrier *out, size_t capacity,
                             zd12_barrier_stats *stats)
{
    if ((!r && resource_count) || (!uses && count) || (!out && capacity) || !stats)
        return ZCONTRACT_INVALID_ARG;
    if (!resource_valid(r, resource_count, slots) || !uses_valid(r, resource_count, uses, count))
        return ZCONTRACT_INVALID_ARG;
    if (!count) {
        *stats = (zd12_barrier_stats){0};
        return ZCONTRACT_OK;
    }
    if (!valid_state_buffers(states, scratch, slots))
        return ZCONTRACT_INVALID_ARG;
    memcpy(scratch, states, slots * sizeof(*states));
    batcher batch = {0};
    zd12_result rc = solve(r, scratch, uses, count, &batch);
    if (rc != ZCONTRACT_OK)
        return rc;
    if (batch.stats.batches > capacity)
        return ZCONTRACT_CAPACITY;
    batch = (batcher){.out = out};
    rc = solve(r, states, uses, count, &batch);
    if (rc == ZCONTRACT_OK)
        *stats = batch.stats;
    return rc;
}

static zd12_result lower_texture(const zd12_barrier *b, zd12_texture_abi *t, uint32_t mips,
                                 uint32_t arrays, uint32_t planes, uint32_t *cursor)
{
    uint64_t per_plane = (uint64_t)mips * arrays;
    if (!per_plane || per_plane > UINT32_MAX || !planes)
        return ZCONTRACT_OUT_OF_RANGE;
    uint64_t total = per_plane * planes;
    if (total > UINT32_MAX || b->first >= total || b->count > total - b->first)
        return ZCONTRACT_OUT_OF_RANGE;
    uint32_t sub = b->first + *cursor;
    uint32_t remaining = b->count - *cursor;
    if (!sub && remaining == total) {
        t->subresources.index = UINT32_MAX;
        *cursor += remaining;
        return ZCONTRACT_OK;
    }
    uint32_t first_mip = sub % mips;
    uint32_t run = mips - first_mip;
    if (run > remaining)
        run = remaining;
    t->subresources.index = first_mip;
    t->subresources.mips = run;
    t->subresources.array = sub / mips % arrays;
    t->subresources.arrays = 1;
    t->subresources.plane = (uint32_t)(sub / per_plane);
    t->subresources.planes = 1;
    *cursor += run;
    return ZCONTRACT_OK;
}

zd12_result zd12_barrier_lower(const zd12_barrier *b, void *resource, uint32_t mips,
                              uint32_t arrays, uint32_t planes, uint32_t *cursor,
                              zd12_native_barrier *out)
{
    if (!b || !cursor || !out || *cursor >= b->count || b->kind > ZD12_BUFFER)
        return ZCONTRACT_INVALID_ARG;
    if ((b->kind != ZD12_GLOBAL && !resource) || (b->kind != ZD12_TEXTURE && b->count != 1))
        return ZCONTRACT_INVALID_ARG;
    const zd12_global_abi scope = {b->before.sync, b->after.sync, b->before.access, b->after.access};
    zd12_native_barrier native;
    if (b->kind == ZD12_TEXTURE) {
        native.texture = (zd12_texture_abi){
            .scope = scope, .layout_before = b->before.layout, .layout_after = b->after.layout,
            .resource = resource, .flags = b->discard
        };
        zd12_result rc = lower_texture(b, &native.texture, mips, arrays, planes, cursor);
        if (rc != ZCONTRACT_OK)
            return rc;
    } else {
        if (b->kind == ZD12_BUFFER)
            native.buffer = (zd12_buffer_abi){scope, resource, 0, UINT64_MAX};
        else
            native.global = scope;
        ++*cursor;
    }
    *out = native;
    return ZCONTRACT_OK;
}
