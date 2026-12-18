/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

bool zb_init(zb_tree *t, zb_node *nodes, size_t slots, double margin, double prediction)
{
    if (!t || !nodes || !slots || slots >= ZB_NONE || slots > SIZE_MAX / sizeof *nodes)
        return false;
    if (!separate(t, sizeof *t, nodes, slots * sizeof *nodes) ||
        !bounded(margin) || margin < 0 || !bounded(prediction) || prediction < 0)
        return false;
    *t = (zb_tree){nodes, (uint32_t)slots, ZB_NONE, 0, 0, margin, prediction, 1};
    for (uint32_t i = 0; i < slots; ++i)
        nodes[i] = (zb_node){.parent = i+1, .height = ZB_NONE};
    nodes[slots-1].parent = ZB_NONE;
    return true;
}

static bool expand(const zb_tree *t, zb_box b, zb_vec v, zb_box *fat)
{
    for (int i = 0; i < 3; ++i) {
        if (!bounded(b.lo[i]) || !bounded(b.hi[i]) || b.lo[i] > b.hi[i] ||
            !bounded(v.v[i])) return false;
        double d = v.v[i] * t->prediction;
        fat->lo[i] = b.lo[i] - t->margin + (d < 0 ? d : 0);
        fat->hi[i] = b.hi[i] + t->margin + (d > 0 ? d : 0);
        if (!bounded(fat->lo[i]) || !bounded(fat->hi[i])) return false;
    }
    return true;
}

static zb_box combine(zb_box a, zb_box b)
{
    for (int i = 0; i < 3; ++i) {
        if (b.lo[i] < a.lo[i]) a.lo[i] = b.lo[i];
        if (b.hi[i] > a.hi[i]) a.hi[i] = b.hi[i];
    }
    return a;
}

/* The frontier occupies an independent field in the node array. */
static void push(zb_node *n, uint32_t pos, uint32_t index, double cost)
{
    while (pos && n[(pos-1)/2].pending.cost > cost) {
        n[pos].pending = n[(pos-1)/2].pending;
        pos = (pos-1)/2;
    }
    n[pos].pending.index = index;
    n[pos].pending.cost = cost;
}

static void pop(zb_node *n, uint32_t size)
{
    uint32_t i = 0;
    while (i < size/2) {
        uint32_t j = i*2+1;
        if (j+1 < size && n[j+1].pending.cost < n[j].pending.cost) ++j;
        if (n[size].pending.cost <= n[j].pending.cost) break;
        n[i].pending = n[j].pending;
        i = j;
    }
    n[i].pending = n[size].pending;
}

static uint32_t sibling(zb_tree *t, zb_box box)
{
    zb_node *n = t->nodes;
    uint32_t best = t->root, size = 1;
    double base = area(box), limit = area(combine(n[best].fat, box));
    push(n, 0, best, 0);
    while (size && n[0].pending.cost + base < limit) {
        uint32_t i = n[0].pending.index;
        double inherited = n[0].pending.cost;
        pop(n, --size);
        double joined = area(combine(n[i].fat, box));
        if (inherited + joined < limit) {
            limit = inherited + joined;
            best = i;
        }
        double lower = inherited + (joined - area(n[i].fat));
        if (n[i].height && lower + base < limit) {
            push(n, size++, n[i].child[0], lower);
            push(n, size++, n[i].child[1], lower);
        }
    }
    return best;
}

static uint32_t take(zb_tree *t)
{
    uint32_t i = t->spare;
    zb_node *p = &t->nodes[i];
    t->spare = p->parent;
    p->height = 0;
    return i;
}

static void recycle(zb_tree *t, uint32_t i)
{
    t->nodes[i].height = ZB_NONE;
    t->nodes[i].parent = t->spare;
    t->spare = i;
}

static void replace(zb_tree *t, uint32_t old, uint32_t fresh)
{
    zb_node *n = t->nodes;
    uint32_t parent = n[old].parent;
    n[fresh].parent = parent;
    if (parent == ZB_NONE) t->root = fresh;
    else n[parent].child[n[parent].child[1] == old] = fresh;
}

static void refit(zb_node *n, uint32_t i)
{
    zb_node *a = &n[n[i].child[0]], *b = &n[n[i].child[1]];
    n[i].fat = combine(a->fat, b->fat);
    n[i].height = 1 + (a->height > b->height ? a->height : b->height);
}

static int taller(zb_node *n, uint32_t i)
{
    return n[n[i].child[1]].height > n[n[i].child[0]].height;
}

/* Children are unordered. Transfer the shorter grandchild to the demoted node. */
static void repair(zb_tree *t, uint32_t i)
{
    zb_node *n = t->nodes;
    while (i != ZB_NONE) {
        int side = taller(n, i);
        uint32_t high = n[i].child[side], low = n[i].child[!side];
        if (n[high].height > n[low].height + 1) {
            int k = !taller(n, high);
            uint32_t mid = n[high].child[k];
            replace(t, i, high);
            n[i].child[side] = mid;
            n[mid].parent = i;
            n[high].child[k] = i;
            n[i].parent = high;
            refit(n, i);
            i = high;
        }
        refit(n, i);
        i = n[i].parent;
    }
}

static void attach(zb_tree *t, uint32_t leaf)
{
    zb_node *n = t->nodes;
    if (t->root == ZB_NONE) {
        t->root = leaf;
        n[leaf].parent = ZB_NONE;
        return;
    }
    uint32_t s = sibling(t, n[leaf].fat);
    /* Join a tall winning subtree along its spine to preserve the AVL bound. */
    while (n[s].height > 1) s = n[s].child[!taller(n, s)];
    uint32_t p = take(t);
    replace(t, s, p);
    n[p].child[0] = s;
    n[p].child[1] = leaf;
    n[s].parent = n[leaf].parent = p;
    repair(t, p);
}

static void detach(zb_tree *t, uint32_t leaf)
{
    zb_node *n = t->nodes;
    uint32_t p = n[leaf].parent;
    if (p == ZB_NONE) {
        t->root = ZB_NONE;
        return;
    }
    uint32_t other = n[p].child[n[p].child[0] == leaf];
    replace(t, p, other);
    recycle(t, p);
    repair(t, n[other].parent);
}

static bool live(const zb_tree *t, zb_id id)
{
    return t && t->nodes && t->revision < UINT64_MAX && id.slot < t->capacity &&
           t->nodes[id.slot].height == 0 && t->nodes[id.slot].generation == id.generation;
}

zb_id zb_insert(zb_tree *t, zb_box b, zb_vec v)
{
    zb_box fat;
    if (!t || !t->nodes || t->revision == UINT64_MAX || t->spare == ZB_NONE ||
        (t->count && t->nodes[t->spare].parent == ZB_NONE) ||
        !expand(t, b, v, &fat)) return missing;
    uint32_t i = take(t);
    zb_node *p = &t->nodes[i];
    p->tight = b;
    p->fat = fat;
    attach(t, i);
    ++t->count;
    ++t->revision;
    return (zb_id){i, ++p->generation};
}

bool zb_remove(zb_tree *t, zb_id id)
{
    if (!live(t, id)) return false;
    detach(t, id.slot);
    if (id.generation < UINT32_MAX) recycle(t, id.slot);
    else t->nodes[id.slot].height = ZB_NONE;
    --t->count;
    ++t->revision;
    return true;
}

enum zb_motion zb_move(zb_tree *t, zb_id id, zb_box b, zb_vec v)
{
    zb_box fat;
    if (!live(t, id) || !expand(t, b, v, &fat)) return ZB_INVALID;
    zb_node *p = &t->nodes[id.slot];
    p->tight = b;
    ++t->revision;
    for (int i = 0; i < 3; ++i) {
        if (b.lo[i] < p->fat.lo[i] || b.hi[i] > p->fat.hi[i]) {
            detach(t, id.slot);
            p->fat = fat;
            attach(t, id.slot);
            return ZB_REINSERTED;
        }
    }
    return ZB_CONTAINED;
}
