/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* 1D interval tree: search tree keyed by (lo, hi, handle), augmented with
 * the largest hi of each subtree. */
#include "zquadtree/zquadtree.h"

#include <math.h>
#include <stddef.h>
#include <string.h>

#define ZQT_NIL UINT32_MAX

struct zqt_it_pos {
    uint32_t parent;              /* slot that would hold the key's parent */
    uint32_t found;               /* slot already holding the key, else ZQT_NIL */
    bool left;                    /* the key belongs to parent's left side */
};

static bool it_ok(const struct zqt_interval_tree *it)
{
    return it != NULL && it->nodes != NULL && it->node_cap != 0;
}

static int32_t it_cmp(double lo, double hi, uint32_t handle,
                      const struct zqt_it_node *n)
{
    if (lo != n->lo) return lo < n->lo ? -1 : 1;
    if (hi != n->hi) return hi < n->hi ? -1 : 1;
    if (handle != n->handle) return handle < n->handle ? -1 : 1;
    return 0;
}

static void it_pull(struct zqt_it_node *nodes, uint32_t u)
{
    struct zqt_it_node *n = &nodes[u];
    n->max_hi = n->hi;
    if (n->left != ZQT_NIL && nodes[n->left].max_hi > n->max_hi)
        n->max_hi = nodes[n->left].max_hi;
    if (n->right != ZQT_NIL && nodes[n->right].max_hi > n->max_hi)
        n->max_hi = nodes[n->right].max_hi;
}

/* Rotates x above its parent p. Returns p's former parent (ZQT_NIL at root). */
static uint32_t it_lift(struct zqt_interval_tree *it, uint32_t p, uint32_t x)
{
    struct zqt_it_node *nodes = it->nodes;
    uint32_t g = nodes[p].parent;
    uint32_t moved;
    if (nodes[p].left == x) {
        moved = nodes[x].right;
        nodes[p].left = moved;
        nodes[x].right = p;
    } else {
        moved = nodes[x].left;
        nodes[p].right = moved;
        nodes[x].left = p;
    }
    if (moved != ZQT_NIL) nodes[moved].parent = p;
    nodes[x].parent = g;
    nodes[p].parent = x;
    if (g == ZQT_NIL) it->root = x;
    else if (nodes[g].left == p) nodes[g].left = x;
    else nodes[g].right = x;
    it_pull(nodes, p);
    it_pull(nodes, x);
    return g;
}

static uint32_t it_priority(double lo, double hi, uint32_t handle)
{
    uint64_t a, b, h = 0xcbf29ce484222325ULL;
    memcpy(&a, &lo, sizeof a);
    memcpy(&b, &hi, sizeof b);
    h = (h ^ a) * 0x100000001b3ULL;
    h = (h ^ b) * 0x100000001b3ULL;
    h = (h ^ handle) * 0x100000001b3ULL;
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    h *= 0xc4ceb9fe1a85ec53ULL;
    h ^= h >> 33;
    return (uint32_t)h;
}

static void it_locate(const struct zqt_interval_tree *it, double lo, double hi,
                      uint32_t handle, struct zqt_it_pos *pos)
{
    uint32_t cur = it->root;
    pos->parent = ZQT_NIL;
    pos->found = ZQT_NIL;
    pos->left = false;
    while (cur != ZQT_NIL) {
        int32_t c = it_cmp(lo, hi, handle, &it->nodes[cur]);
        if (c == 0) {
            pos->found = cur;
            return;
        }
        pos->parent = cur;
        pos->left = c < 0;
        cur = pos->left ? it->nodes[cur].left : it->nodes[cur].right;
    }
}

static uint32_t it_alloc(struct zqt_interval_tree *it)
{
    uint32_t slot = it->free_head;
    if (slot == ZQT_NIL) return ZQT_NIL;
    it->free_head = it->nodes[slot].left;
    it->node_count++;
    return slot;
}

enum zqt_status zqt_it_init(struct zqt_interval_tree *it, struct zqt_it_node *nodes,
                            uint32_t node_cap)
{
    if (it == NULL || nodes == NULL || node_cap == 0) return ZQT_ERR_ARG;
    it->nodes = nodes;
    it->node_cap = node_cap;
    it->node_count = 0;
    it->root = ZQT_NIL;
    it->free_head = 0;
    for (uint32_t i = 0; i < node_cap; i++)
        nodes[i].left = i + 1 < node_cap ? i + 1 : ZQT_NIL;
    return ZQT_OK;
}

/* Links the fresh node u below pos, rotates it up while the heap order is
 * violated, then refreshes max_hi along the way to the root. */
static void it_attach(struct zqt_interval_tree *it, uint32_t u,
                      const struct zqt_it_pos *pos)
{
    struct zqt_it_node *nodes = it->nodes;
    nodes[u].parent = pos->parent;
    if (pos->parent == ZQT_NIL) it->root = u;
    else if (pos->left) nodes[pos->parent].left = u;
    else nodes[pos->parent].right = u;
    while (nodes[u].parent != ZQT_NIL && nodes[nodes[u].parent].prio > nodes[u].prio)
        it_lift(it, nodes[u].parent, u);
    for (uint32_t a = nodes[u].parent; a != ZQT_NIL; a = nodes[a].parent)
        it_pull(nodes, a);
}

enum zqt_status zqt_it_insert(struct zqt_interval_tree *it, double lo, double hi,
                              uint32_t handle)
{
    struct zqt_it_pos pos;
    struct zqt_it_node *n;
    uint32_t u;
    if (!it_ok(it)) return ZQT_ERR_ARG;
    if (!isfinite(lo) || !isfinite(hi) || lo > hi) return ZQT_ERR_ARG;
    it_locate(it, lo, hi, handle, &pos);
    if (pos.found != ZQT_NIL) return ZQT_ERR_STATE;
    u = it_alloc(it);
    if (u == ZQT_NIL) return ZQT_ERR_CAPACITY;
    n = &it->nodes[u];
    *n = (struct zqt_it_node){ lo, hi, hi, handle, it_priority(lo, hi, handle),
                               ZQT_NIL, ZQT_NIL, pos.parent };
    it_attach(it, u, &pos);
    return ZQT_OK;
}

/* Rotates u down until it is a leaf, unlinks it, then refreshes max_hi up
 * the path its removal shortened. */
static void it_detach(struct zqt_interval_tree *it, uint32_t u)
{
    struct zqt_it_node *nodes = it->nodes;
    uint32_t l, r, p;
    for (;;) {
        l = nodes[u].left;
        r = nodes[u].right;
        if (l == ZQT_NIL && r == ZQT_NIL) break;
        if (r == ZQT_NIL || (l != ZQT_NIL && nodes[l].prio <= nodes[r].prio))
            it_lift(it, u, l);
        else
            it_lift(it, u, r);
    }
    p = nodes[u].parent;
    if (p == ZQT_NIL) it->root = ZQT_NIL;
    else if (nodes[p].left == u) nodes[p].left = ZQT_NIL;
    else nodes[p].right = ZQT_NIL;
    for (; p != ZQT_NIL; p = nodes[p].parent) it_pull(nodes, p);
}

enum zqt_status zqt_it_remove(struct zqt_interval_tree *it, double lo, double hi,
                              uint32_t handle)
{
    struct zqt_it_pos pos;
    if (!it_ok(it)) return ZQT_ERR_ARG;
    it_locate(it, lo, hi, handle, &pos);
    if (pos.found == ZQT_NIL) return ZQT_ERR_ABSENT;
    it_detach(it, pos.found);
    it->nodes[pos.found].left = it->free_head;
    it->free_head = pos.found;
    it->node_count--;
    return ZQT_OK;
}

/* First node after u's subtree in pre-order, using parent links only. */
static uint32_t it_after(const struct zqt_it_node *nodes, uint32_t u)
{
    uint32_t p = nodes[u].parent;
    while (p != ZQT_NIL) {
        if (nodes[p].left == u && nodes[p].right != ZQT_NIL) return nodes[p].right;
        u = p;
        p = nodes[p].parent;
    }
    return ZQT_NIL;
}

struct zqt_hit_cur {
    uint32_t *out;
    uint32_t cap, count;
    bool collect;
};

static void it_visit(const struct zqt_interval_tree *it, double a, double b,
                     struct zqt_hit_cur *cur)
{
    const struct zqt_it_node *nodes = it->nodes;
    uint32_t u = it->root;
    while (u != ZQT_NIL) {
        const struct zqt_it_node *n = &nodes[u];
        if (n->max_hi < a) {                      /* nothing here reaches a */
            u = it_after(nodes, u);
            continue;
        }
        if (n->lo <= b && n->hi >= a) {
            if (cur->collect && cur->count < cur->cap) cur->out[cur->count] = n->handle;
            cur->count++;
        }
        if (n->left != ZQT_NIL && nodes[n->left].max_hi >= a) {
            u = n->left;
            continue;
        }
        if (n->lo > b || n->right == ZQT_NIL) {   /* every right key exceeds b */
            u = it_after(nodes, u);
            continue;
        }
        u = n->right;
    }
}

enum zqt_status zqt_it_query(const struct zqt_interval_tree *it, double a, double b,
                             uint32_t *out, uint32_t out_cap, uint32_t *out_count)
{
    struct zqt_hit_cur cur;
    if (!it_ok(it) || out_count == NULL) return ZQT_ERR_ARG;
    if (out == NULL && out_cap != 0) return ZQT_ERR_ARG;
    if (!isfinite(a) || !isfinite(b) || a > b) return ZQT_ERR_ARG;
    cur = (struct zqt_hit_cur){ out, out_cap, 0, false };
    it_visit(it, a, b, &cur);
    *out_count = cur.count;
    if (cur.count > out_cap) return ZQT_ERR_CAPACITY;
    cur.collect = true;
    cur.count = 0;
    it_visit(it, a, b, &cur);
    return ZQT_OK;
}
