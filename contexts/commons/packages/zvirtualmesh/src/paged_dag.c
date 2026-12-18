/* SPDX-License-Identifier: Apache-2.0 */
#include "zvirtualmesh/zvirtualmesh.h"
#include <math.h>

static double length(double x, double y, double z)
{
    return sqrt(x*x + y*y + z*z);
}

static double distance3(const double a[3], const double b[3])
{
    return length(a[0]-b[0], a[1]-b[1], a[2]-b[2]);
}

/* Merge enclosing spheres and recheck distances at the rounded center. */
static void merge(struct zvm_bvh_node *n, const double p[3], double r, double error)
{
    if (error > n->error) n->error = error;
    double d = distance3(n->center, p);
    if (d + r <= n->radius) return;
    if (n->radius < 0 || d + n->radius <= r) {
        for (unsigned k = 0; k < 3; ++k) n->center[k] = p[k];
        n->radius = r;
        return;
    }
    double shift = (d + r - n->radius) / (2*d);
    struct zvm_bvh_node old = *n;
    for (unsigned k = 0; k < 3; ++k)
        n->center[k] += shift * (p[k] - n->center[k]);
    n->radius = fmax(distance3(old.center,n->center) + old.radius,
                     distance3(p,n->center) + r);
}

static bool geometry(const struct zvm_paged_dag *d, uint32_t i)
{
    const struct zvm_group_desc *g = d->groups+i;
    struct zvm_bvh_node *n = d->nodes+i;
    *n = (struct zvm_bvh_node){.radius = -1};
    const struct zvm_cluster_desc *first = d->clusters + g->first_cluster;
    for (size_t j = 0; j < g->cluster_count; ++j) {
        const struct zvm_cluster_desc *c = first+j;
        if (c->group_id != i || c->parent_group_id != first->parent_group_id ||
            !c->tri_count || !isfinite(c->radius) || c->radius < 0 ||
            !isfinite(c->lod_error) || c->lod_error < 0) return false;
        double p[] = {c->center[0], c->center[1], c->center[2]};
        if (!isfinite(length(p[0],p[1],p[2]))) return false;
        merge(n, p, c->radius, c->lod_error);
    }
    return g->child_count || n->error == 0;
}

static bool ranges(const struct zvm_paged_dag *d)
{
    size_t offset = 0, links = 0;
    for (uint32_t i = 0; i < d->group_count; ++i) {
        const struct zvm_group_desc *g = d->groups+i;
        if (!g->cluster_count || g->first_cluster != offset ||
            g->cluster_count > d->cluster_count-offset) return false;
        if (g->child_count && (g->first_child <= i || g->first_child >= d->group_count ||
            g->child_count > d->group_count-g->first_child)) return false;
        offset += g->cluster_count;
        links += g->child_count;
        if (links >= d->group_count || !geometry(d,i)) return false;
    }
    return offset == d->cluster_count && links == d->group_count-1;
}

bool zvm_paged_build(struct zvm_paged_dag *d)
{
    if (!d || !d->clusters || !d->nodes || !d->groups || !d->group_count ||
        d->group_count > ZVM_NO_GROUP || !ranges(d) ||
        d->clusters[0].parent_group_id != ZVM_NO_GROUP) return false;
    d->nodes[0].parent_error = INFINITY;
    for (uint32_t i = d->group_count; i-- > 0;) {
        const struct zvm_group_desc *g = d->groups+i;
        for (uint32_t j = 0; j < g->child_count; ++j) {
            uint32_t k = g->first_child+j;
            if (d->clusters[d->groups[k].first_cluster].parent_group_id != i) return false;
            const struct zvm_bvh_node *child = d->nodes+k;
            merge(d->nodes+i, child->center, child->radius, child->error);
        }
        for (uint32_t j = 0; j < g->child_count; ++j)
            d->nodes[g->first_child+j].parent_error = d->nodes[i].error;
    }
    return true;
}

struct traversal {
    const struct zvm_paged_dag *dag;
    const zvm_view *view;
    struct zvm_page_cache *cache;
    struct zvm_frame *frame;
    double normals[ZVM_PLANES];
};

static bool prepare(struct traversal *t)
{
    const zvm_view *v = t->view;
    if (!v || v->planes > ZVM_PLANES || !isfinite(v->scale) || v->scale <= 0 ||
        !isfinite(v->threshold) || v->threshold < 0) return false;
    for (unsigned i = 0; i < 3; ++i)
        if (!isfinite(v->eye[i])) return false;
    for (unsigned i = 0; i < v->planes; ++i) {
        const float *p = v->plane[i];
        double n = length(p[0],p[1],p[2]);
        if (!isfinite(n) || n <= 0 || !isfinite(p[3])) return false;
        t->normals[i] = n;
    }
    return true;
}

static bool culled(const struct traversal *t, const double p[3], double radius)
{
    const zvm_view *v = t->view;
    for (unsigned i = 0; i < v->planes; ++i) {
        const float *a = v->plane[i];
        double side = a[0]*p[0] + a[1]*p[1] + a[2]*p[2] + a[3];
        if (side < -radius*t->normals[i]) return true;
    }
    struct zvm_frame *f = t->frame;
    return f->occluded && f->occluded(f->context, p, radius);
}

static double nearest(const zvm_view *v, const struct zvm_bvh_node *n)
{
    const double *p = n->center;
    return length(p[0]-v->eye[0],p[1]-v->eye[1],p[2]-v->eye[2]) - n->radius;
}

static bool ahead(struct zvm_page_request a, struct zvm_page_request b)
{
    return a.priority > b.priority || (a.priority == b.priority && a.page_id < b.page_id);
}

static void request(struct zvm_frame *f, uint32_t id, double priority)
{
    struct zvm_page_request item = {priority,id};
    struct zvm_page_request *q = f->requests;
    if (!f->request_capacity) return;
    if (f->pending == f->request_capacity && !ahead(item,q[f->pending-1])) return;
    size_t i = 0;
    while (i < f->pending && q[i].page_id != id) ++i;
    if (i < f->pending && !ahead(item,q[i])) return;
    if (i == f->request_capacity) --i;
    else if (i == f->pending) ++f->pending;
    while (i && ahead(item,q[i-1])) {
        q[i] = q[i-1];
        --i;
    }
    q[i] = item;
}

static bool push(struct traversal *t, uint32_t i, size_t *depth)
{
    struct zvm_frame *f = t->frame;
    const struct zvm_bvh_node *n = t->dag->nodes+i;
    ++f->visited;
    if (culled(t,n->center,n->radius)) return true;
    if (*depth == f->stack_capacity) return false;
    double d = nearest(t->view,n);
    double sse = n->error == 0 ? 0 : d <= 0 ? INFINITY : n->error*t->view->scale/d;
    f->stack[(*depth)++] = (struct zvm_stack_entry){.group=i,.mark=f->count,.sse=sse};
    return true;
}

/* A page run is touched once. All peers must be available together. */
static bool emit(struct traversal *t, size_t depth, bool *missing)
{
    struct zvm_frame *f = t->frame;
    struct zvm_stack_entry *e = f->stack+depth-1;
    const struct zvm_group_desc *g = t->dag->groups+e->group;
    double d = nearest(t->view,t->dag->nodes+e->group);
    double priority = depth == 1 || d <= 0 ? INFINITY : f->stack[depth-2].sse/d;
    uint32_t last = 0;
    bool have_page = false;
    *missing = false;
    for (size_t j = 0; j < g->cluster_count; ++j) {
        size_t index = g->first_cluster+j;
        const struct zvm_cluster_desc *c = t->dag->clusters+index;
        double p[] = {c->center[0],c->center[1],c->center[2]};
        if (culled(t,p,c->radius)) continue;
        if (!have_page || last != c->page_id) {
            have_page = true;
            last = c->page_id;
            if (!zvm_cache_touch(t->cache,last)) {
                request(f,last,priority);
                *missing = true;
            }
        }
        if (*missing) continue;
        if (f->count == f->visible_capacity) return false;
        f->visible[f->count++] = index;
    }
    if (*missing) f->count = e->mark;
    return true;
}

static bool walk(struct traversal *t)
{
    struct zvm_frame *f = t->frame;
    size_t depth = 0;
    if (!push(t,0,&depth)) return false;
    while (depth) {
        struct zvm_stack_entry *e = f->stack+depth-1;
        const struct zvm_group_desc *g = t->dag->groups+e->group;
        bool refine = e->sse > t->view->threshold;
        if (refine && e->next_child < g->child_count) {
            if (!push(t,g->first_child+e->next_child++,&depth)) return false;
            continue;
        }
        bool missing = false;
        if (!refine || e->missing) {
            /* Roll back every sibling before substituting their parent. */
            f->count = e->mark;
            if (!emit(t,depth,&missing)) return false;
            if (refine && !missing) ++f->fallbacks;
        }
        --depth;
        if (missing && !depth) return false;
        if (missing) f->stack[depth-1].missing = true;
    }
    return true;
}

bool zvm_paged_select(const struct zvm_paged_dag *d, const zvm_view *v,
                      struct zvm_page_cache *c, struct zvm_frame *f)
{
    if (!f) return false;
    f->count = f->pending = f->visited = f->fallbacks = 0;
    if (!d || !d->group_count || !d->nodes || !d->clusters || !d->groups ||
        !c || !f->stack || !f->visible || (f->request_capacity && !f->requests)) return false;
    struct traversal t = {d,v,c,f,{0}};
    if (prepare(&t) && walk(&t)) return true;
    f->count = f->pending = 0;
    return false;
}
