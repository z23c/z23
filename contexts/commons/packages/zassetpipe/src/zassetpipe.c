/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zap_internal.h"

#include <string.h>

bool zap_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return an && bn && (x < y ? y - x < an : x - y < bn);
}

bool zap_hash_ok(const struct zap_hash *h)
{
    if (h->width != 8 && h->width != ZAP_HASH_BYTES) return false;
    for (uint8_t i = h->width; i < ZAP_HASH_BYTES; ++i)
        if (h->bytes[i] != 0) return false;
    return true;
}

bool zap_same_recipe(const struct zap_node *a, const struct zap_node *b)
{
    return a->source.width == b->source.width &&
           a->options.width == b->options.width &&
           !memcmp(a->source.bytes, b->source.bytes, a->source.width) &&
           !memcmp(a->options.bytes, b->options.bytes, a->options.width);
}

struct zap_hash zap_hash_64(uint64_t value)
{
    struct zap_hash h = {.width = 8};
    for (unsigned i = 0; i < 8; ++i)
        h.bytes[7 - i] = (uint8_t)(value >> (i * 8));
    return h;
}

struct zap_hash zap_hash_256(const uint8_t bytes[ZAP_HASH_BYTES])
{
    struct zap_hash h = {0};
    if (!bytes) return h;
    h.width = ZAP_HASH_BYTES;
    memcpy(h.bytes, bytes, ZAP_HASH_BYTES);
    return h;
}

bool zap_terminal(enum zap_state state)
{
    return state == ZAP_STATE_READY || state == ZAP_STATE_FAILED ||
           state == ZAP_STATE_CANCELLED;
}

static bool shape_basic(const struct zap *p, const struct zap_node *n)
{
    if (!zap_hash_ok(&n->source) || !zap_hash_ok(&n->options)) return false;
    if (n->dep_count > ZAP_MAX_DEPS || n->state == ZAP_STATE_INVALID ||
        n->state > ZAP_STATE_CANCELLED || n->root_active > 1) return false;
    return n->refs <= p->node_count;
}

static bool state_shape(const struct zap_node *n)
{
    if (n->state == ZAP_STATE_IDLE && (n->refs || n->root_active)) return false;
    if ((n->state == ZAP_STATE_PENDING || n->state == ZAP_STATE_INFLIGHT) && !n->refs)
        return false;
    if (zap_terminal(n->state) && n->root_active) return false;
    return n->state != ZAP_STATE_FAILED && n->state != ZAP_STATE_CANCELLED;
}

static bool node_shape(const struct zap *p, zap_id i)
{
    const struct zap_node *n = &p->nodes[i];
    if (!shape_basic(p, n)) return false;
    if (!state_shape(n) && (n->refs || n->root_active)) return false;
    for (uint16_t d = 0; d < n->dep_count; ++d) {
        if (n->deps[d] >= p->node_count || n->deps[d] == i) return false;
        for (uint16_t e = 0; e < d; ++e)
            if (n->deps[d] == n->deps[e]) return false;
    }
    return true;
}

static bool counters_ok(const struct zap *p)
{
    size_t pending = 0;
    uint32_t jobs = 0;
    uint64_t bytes = 0;
    for (zap_id i = 0; i < p->node_count; ++i) {
        const struct zap_node *n = &p->nodes[i];
        if (!node_shape(p, i)) return false;
        if (n->state == ZAP_STATE_PENDING) ++pending;
        if (n->state == ZAP_STATE_INFLIGHT || n->state == ZAP_STATE_CANCELLING) {
            ++jobs;
            if (UINT64_MAX - bytes < n->bytes) return false;
            bytes += n->bytes;
        }
    }
    return pending == p->pending_count && jobs == p->inflight_jobs &&
           bytes == p->active_bytes;
}

static bool limits_ok(const struct zap *p)
{
    return p->magic == ZAP_MAGIC && p->nodes && p->node_cap &&
           p->node_cap <= ZAP_MAX_NODES && p->node_count <= p->node_cap &&
           p->max_pending && p->max_pending <= p->node_cap &&
           p->max_inflight_jobs && p->max_inflight_jobs <= p->node_cap &&
           p->pending_count <= p->max_pending &&
           p->inflight_jobs <= p->max_inflight_jobs &&
           p->active_bytes <= p->max_inflight_bytes;
}

bool zap_valid(const struct zap *p)
{
    return p && limits_ok(p) && counters_ok(p);
}

static bool config_ok(const struct zap_config *c, size_t cap)
{
    return c->max_pending && c->max_inflight_jobs && c->max_pending <= cap &&
           c->max_inflight_jobs <= cap;
}

enum zap_status zap_init(struct zap *p, struct zap_node *nodes,
                         size_t cap, const struct zap_config *config)
{
    if (!p || !nodes || !config || !cap) return ZAP_ERR_ARG;
    struct zap_config c = *config;
    if (cap > ZAP_MAX_NODES || !config_ok(&c, cap)) return ZAP_ERR_CAPACITY;
    size_t bytes = cap * sizeof *nodes;
    if (zap_overlap(p, sizeof *p, nodes, bytes) ||
        zap_overlap(config, sizeof c, p, sizeof *p) ||
        zap_overlap(config, sizeof c, nodes, bytes)) return ZAP_ERR_ALIAS;
    memset(nodes, 0, bytes);
    struct zap next = {.nodes = nodes, .node_cap = cap,
        .max_inflight_bytes = c.max_inflight_bytes,
        .max_inflight_jobs = c.max_inflight_jobs, .max_pending = c.max_pending,
        .magic = ZAP_MAGIC};
    *p = next;
    return ZAP_OK;
}

static enum zap_status deps_check(const struct zap *p, const struct zap_asset *a)
{
    if (a->dep_count > ZAP_MAX_DEPS) return ZAP_ERR_CAPACITY;
    for (uint16_t d = 0; d < a->dep_count; ++d) {
        if (a->deps[d] >= p->node_count) return ZAP_ERR_UNKNOWN;
        for (uint16_t e = 0; e < d; ++e)
            if (a->deps[d] == a->deps[e]) return ZAP_ERR_DUPLICATE;
    }
    return ZAP_OK;
}

static enum zap_status recipe_check(const struct zap *p, const struct zap_asset *a)
{
    struct zap_node key = {.source = a->source, .options = a->options};
    for (zap_id i = 0; i < p->node_count; ++i)
        if (zap_same_recipe(&p->nodes[i], &key) &&
            (p->nodes[i].kind != a->kind || p->nodes[i].bytes != a->bytes))
            return ZAP_ERR_MISMATCH;
    return ZAP_OK;
}

static bool register_alias(const struct zap *p, const struct zap_asset *a,
                           const zap_id *out)
{
    size_t size = p->node_cap * sizeof *p->nodes;
    size_t deps_size = a->dep_count * sizeof *a->deps;
    return zap_overlap(a, sizeof *a, p, sizeof *p) ||
           zap_overlap(a, sizeof *a, p->nodes, size) ||
           zap_overlap(out, sizeof *out, p, sizeof *p) ||
           zap_overlap(out, sizeof *out, p->nodes, size) ||
           zap_overlap(out, sizeof *out, a, sizeof *a) ||
           zap_overlap(a->deps, deps_size, p, sizeof *p) ||
           zap_overlap(a->deps, deps_size, p->nodes, size) ||
           zap_overlap(a->deps, deps_size, out, sizeof *out);
}

enum zap_status zap_register(struct zap *p, const struct zap_asset *asset, zap_id *out)
{
    if (!zap_valid(p) || !asset || !out) return ZAP_ERR_ARG;
    if (register_alias(p, asset, out)) return ZAP_ERR_ALIAS;
    struct zap_asset a = *asset;
    if (!zap_hash_ok(&a.source) || !zap_hash_ok(&a.options) ||
        (a.dep_count && !a.deps)) return ZAP_ERR_ARG;
    enum zap_status status = deps_check(p, &a);
    if (status == ZAP_OK) status = recipe_check(p, &a);
    if (status != ZAP_OK) return status;
    if (p->node_count == p->node_cap) return ZAP_ERR_CAPACITY;
    struct zap_node n = {.source = a.source, .options = a.options, .bytes = a.bytes,
        .kind = a.kind, .dep_count = a.dep_count, .state = ZAP_STATE_IDLE};
    for (uint16_t d = 0; d < a.dep_count; ++d) n.deps[d] = a.deps[d];
    zap_id id = (zap_id)p->node_count;
    p->nodes[id] = n;
    ++p->node_count;
    *out = id;
    return ZAP_OK;
}

static bool reaches(const struct zap *p, zap_id start, zap_id target)
{
    uint8_t seen[ZAP_MAX_NODES] = {0};
    zap_id stack[ZAP_MAX_NODES];
    size_t sp = 0;
    stack[sp++] = start;
    seen[start] = 1;
    while (sp) {
        zap_id v = stack[--sp];
        if (v == target) return true;
        const struct zap_node *n = &p->nodes[v];
        for (uint16_t d = 0; d < n->dep_count; ++d) {
            zap_id next = n->deps[d];
            if (!seen[next]) { seen[next] = 1; stack[sp++] = next; }
        }
    }
    return false;
}

enum zap_status zap_add_dependency(struct zap *p, zap_id id, zap_id dependency)
{
    if (!zap_valid(p)) return ZAP_ERR_ARG;
    if (id >= p->node_count || dependency >= p->node_count) return ZAP_ERR_UNKNOWN;
    struct zap_node *n = &p->nodes[id];
    if (n->state != ZAP_STATE_IDLE) return ZAP_ERR_STATE;
    if (id == dependency || reaches(p, dependency, id)) return ZAP_ERR_CYCLE;
    for (uint16_t d = 0; d < n->dep_count; ++d)
        if (n->deps[d] == dependency) return ZAP_ERR_DUPLICATE;
    if (n->dep_count == ZAP_MAX_DEPS) return ZAP_ERR_CAPACITY;
    n->deps[n->dep_count++] = dependency;
    return ZAP_OK;
}

enum zap_state zap_asset_state(const struct zap *p, zap_id id)
{
    return zap_valid(p) && id < p->node_count ? p->nodes[id].state : ZAP_STATE_INVALID;
}

zap_id zap_find(const struct zap *p, const struct zap_hash *source,
                const struct zap_hash *options)
{
    if (!zap_valid(p) || !source || !options ||
        !zap_hash_ok(source) || !zap_hash_ok(options)) return ZAP_ID_NONE;
    struct zap_node key = {.source = *source, .options = *options};
    for (zap_id i = 0; i < p->node_count; ++i)
        if (zap_same_recipe(&p->nodes[i], &key)) return i;
    return ZAP_ID_NONE;
}

uint64_t zap_active_bytes(const struct zap *p) { return zap_valid(p) ? p->active_bytes : 0; }
uint32_t zap_inflight_jobs(const struct zap *p) { return zap_valid(p) ? p->inflight_jobs : 0; }
size_t zap_pending_count(const struct zap *p) { return zap_valid(p) ? p->pending_count : 0; }
