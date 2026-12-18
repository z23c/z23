/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <float.h>

typedef struct zbvh_dyn_tree Tree;
typedef struct zbvh_dyn_node Node;

bool zbvh_dyn_init(Tree *t, Node *nodes, int32_t capacity, float margin)
{
    if (!t || !nodes || capacity <= 0 || !isfinite(margin) || margin < 0) return false;
    *t = (Tree){nodes, capacity, -1, -1, margin};
    for (int32_t i = capacity; i-- > 0;) {
        nodes[i] = (Node){.parent = t->free_head, .height = -1};
        t->free_head = i;
    }
    return true;
}

static int32_t take(Tree *t)
{
    int32_t i = t->free_head;
    t->free_head = t->nodes[i].parent;
    return i;
}

static void recycle(Tree *t, int32_t i)
{
    t->nodes[i].height = -1;
    t->nodes[i].parent = t->free_head;
    t->free_head = i;
}

static void replace(Tree *t, int32_t old, int32_t next)
{
    int32_t p = t->nodes[old].parent;
    if (p < 0) t->root = next;
    else {
        int32_t *c = t->nodes[p].child;
        c[c[1] == old] = next;
    }
    t->nodes[next].parent = p;
}

static void refresh(Node *nodes, int32_t i)
{
    Node *n = nodes + i;
    Node *a = nodes + n->child[0], *b = nodes + n->child[1];
    n->fat = a->fat;
    extend(&n->fat, b->fat);
    n->height = 1 + (a->height > b->height ? a->height : b->height);
}

/* Children are unordered. Promote the heavy child and transfer its
   shorter subtree to the demoted node, including on an inside imbalance. */
static int32_t rotate(Tree *t, int32_t i)
{
    Node *v = t->nodes, *n = v + i;
    int diff = v[n->child[1]].height - v[n->child[0]].height;
    if (diff >= -1 && diff <= 1) return i;
    int side = diff > 0;
    int32_t j = n->child[side];
    int32_t *c = v[j].child;
    int small = v[c[1]].height < v[c[0]].height;
    replace(t, i, j);
    n->child[side] = c[small];
    v[c[small]].parent = i;
    c[small] = i;
    n->parent = j;
    refresh(v, i);
    return j;
}

static void repair(Tree *t, int32_t i)
{
    while (i >= 0) {
        i = rotate(t, i);
        refresh(t->nodes, i);
        i = t->nodes[i].parent;
    }
}

static inline double growth(const struct zbvh_node *a, const struct zbvh_node *b)
{
    double d[3];
    for (unsigned k = 0; k < 3; ++k) {
        float hi = a->max[k] > b->max[k] ? a->max[k] : b->max[k];
        float lo = a->min[k] < b->min[k] ? a->min[k] : b->min[k];
        d[k] = (double)hi - lo;
    }
    return d[0]*d[1] + d[1]*d[2] + d[2]*d[0] - area(*a);
}

static void attach(Tree *t, int32_t i)
{
    Node *v = t->nodes, *n = v + i;
    n->fat = n->tight;
    for (unsigned k = 0; k < 3; ++k) {
        double lo = (double)n->fat.min[k] - t->margin;
        double hi = (double)n->fat.max[k] + t->margin;
        n->fat.min[k] = lo < -FLT_MAX ? -FLT_MAX : (float)lo;
        n->fat.max[k] = hi > FLT_MAX ? FLT_MAX : (float)hi;
    }
    int32_t s = t->root;
    if (s < 0) {
        n->parent = -1;
        t->root = i;
        return;
    }
    while (v[s].height) {
        int32_t *c = v[s].child;
        double a = growth(&v[c[0]].fat, &n->fat);
        double b = growth(&v[c[1]].fat, &n->fat);
        s = c[b < a || (a == b && v[c[1]].height < v[c[0]].height)];
    }
    int32_t p = take(t);
    replace(t, s, p);
    v[s].parent = n->parent = p;
    v[p].child[0] = s;
    v[p].child[1] = i;
    repair(t, p);
}

static void detach(Tree *t, int32_t i)
{
    int32_t p = t->nodes[i].parent;
    if (p < 0) {
        t->root = -1;
        return;
    }
    int32_t *c = t->nodes[p].child;
    int32_t sibling = c[c[0] == i];
    replace(t, p, sibling);
    recycle(t, p);
    repair(t, t->nodes[sibling].parent);
}

int32_t zbvh_dyn_insert(Tree *t, struct zbvh_aabb box, uint32_t id)
{
    if (!t || !valid_box(box) || t->free_head < 0) return -1;
    if (t->root >= 0 && t->nodes[t->free_head].parent < 0) return -1;
    int32_t i = take(t);
    t->nodes[i] = (Node){.tight = box_node(box), .id = id};
    attach(t, i);
    return i;
}

static bool live(const Tree *t, int32_t i)
{
    return t && i >= 0 && i < t->capacity && t->nodes[i].height == 0;
}

bool zbvh_dyn_remove(Tree *t, int32_t i)
{
    if (!live(t, i)) return false;
    detach(t, i);
    recycle(t, i);
    return true;
}

bool zbvh_dyn_move(Tree *t, int32_t i, struct zbvh_aabb box)
{
    if (!live(t, i) || !valid_box(box)) return false;
    Node *n = t->nodes + i;
    n->tight = box_node(box);
    for (unsigned k = 0; k < 3; ++k) {
        if (n->tight.min[k] >= n->fat.min[k] && n->tight.max[k] <= n->fat.max[k]) continue;
        detach(t, i);
        attach(t, i);
        break;
    }
    return true;
}

struct collector { struct zbvh_pair *out; uint64_t cap, total; };

/* Each pair crosses the two branches of exactly one common ancestor. */
static void pairs(const Node *v, int32_t a, int32_t b, struct collector *q)
{
    const Node *x = v + a, *y = v + b;
    const struct zbvh_node *u = x->height ? &x->fat : &x->tight;
    const struct zbvh_node *w = y->height ? &y->fat : &y->tight;
    if (!overlaps(*u, *w)) return;
    if (x->height > y->height) {
        pairs(v, x->child[0], b, q);
        pairs(v, x->child[1], b, q);
    } else if (y->height) {
        pairs(v, a, y->child[0], q);
        pairs(v, a, y->child[1], q);
    } else {
        if (q->total < q->cap)
            q->out[q->total] = x->id < y->id ? (struct zbvh_pair){x->id,y->id}
                                              : (struct zbvh_pair){y->id,x->id};
        ++q->total;
    }
}

uint64_t zbvh_dyn_query_pairs(const Tree *t, struct zbvh_pair *out, uint64_t cap)
{
    if (!t || t->root < 0 || (cap && !out)) return 0;
    struct collector q = {out, cap, 0};
    int32_t stack[levels] = {t->root};
    unsigned top = 1;
    while (top) {
        const Node *n = t->nodes + stack[--top];
        if (!n->height) continue;
        pairs(t->nodes, n->child[0], n->child[1], &q);
        stack[top++] = n->child[0];
        stack[top++] = n->child[1];
    }
    return q.total;
}

bool zbvh_dyn_raycast(const Tree *t, struct zbvh_ray ray, struct zbvh_hit *hit)
{
    if (!hit) return false;
    *hit = (struct zbvh_hit){};
    if (!t || t->root < 0 || !valid_ray(ray)) return false;
    struct trace q = {ray, ray.t_max, hit};
    int32_t stack[levels] = {t->root};
    unsigned top = 1;
    while (top) {
        int32_t i = stack[--top];
        const Node *n = t->nodes + i;
        double d = entry(n->height ? &n->fat : &n->tight, &q);
        if (d > q.limit) continue;
        if (n->height) {
            stack[top++] = n->child[0];
            stack[top++] = n->child[1];
        } else if (!hit->hit || d < q.limit || n->id < hit->user_id) {
            q.limit = d;
            *hit = (struct zbvh_hit){true, (float)d, 0, 0, (uint32_t)i, n->id};
        }
    }
    return hit->hit;
}
