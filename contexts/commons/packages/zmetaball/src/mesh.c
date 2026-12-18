/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef struct {
    zm_grid g;
    zm_mesh *m;
    size_t stride[3], count;
} run;

static V position(const run *r, size_t i)
{
    size_t n = r->stride[1];
    V p = {i%n, i/n%n, i/r->stride[2]};
    return add(r->g.origin,mul(p,r->g.step));
}

static bool buffers_ok(zm_grid g, zm_mesh *m)
{
    region buffers[] = {REGION(m,1), REGION(m->vertices,m->vertex_capacity),
                        REGION(m->faces,m->face_capacity), REGION(g.nodes,g.capacity),
                        {g.data,1,1}, {0}};
    if (g.field != zm_metaballs) return separate(buffers,g.data ? 5 : 4);
    const zm_cloud *cloud = g.data;
    buffers[4] = REGION(cloud,1);
    if (!separate(buffers,5)) return false;
    buffers[5] = REGION(cloud->balls,cloud->count);
    return separate(buffers,6);
}

static bool storage(run *r)
{
    zm_grid g = r->g;
    zm_mesh *m = r->m;
    if (!m || !g.field || !g.cells || g.cells == SIZE_MAX) return false;
    size_t n = g.cells+1;
    if (n > SIZE_MAX/n/n) return false;
    r->stride[0] = 1;
    r->stride[1] = n;
    r->stride[2] = n*n;
    r->count = n*n*n;
    return r->count <= g.capacity && buffers_ok(g,m);
}

static bool boundary(const run *r, size_t i)
{
    for (int k = 0; k < 3; ++k) {
        size_t x = i/r->stride[k]%r->stride[1];
        if (x == 0 || x == r->g.cells) return true;
    }
    return false;
}

static bool sample_grid(run *r)
{
    zm_grid g = r->g;
    if (!(g.step > 0) || !isfinite(g.step) || !valid(g.origin)) return false;
    if (!valid(position(r,r->count-1))) return false;
    for (size_t i = 0; i < r->count; ++i) {
        zm_sample s = g.field(position(r,i),g.data);
        if (!isfinite(s.value) || !valid(s.gradient)) return false;
        if (s.value <= 0 && boundary(r,i)) return false;
        g.nodes[i] = (zm_node){.value=s.value};
    }
    return true;
}

static bool vertex(zm_mesh *m, zm_vertex v, size_t *id)
{
    if (m->nv == m->vertex_capacity || !valid(v.p) || !valid(v.n)) return false;
    m->vertices[m->nv++] = v;
    *id = m->nv;
    return true;
}

/* Cached indices start at one. Coincident endpoint hits collapse to a single index. */
static bool triangle(zm_mesh *m, size_t a, size_t b, size_t c, V outward)
{
    if (!a || !b || !c) return false;
    if (a == b || b == c || c == a) return true;
    V p = m->vertices[a-1].p;
    V n = cross(sub(m->vertices[b-1].p,p),sub(m->vertices[c-1].p,p));
    double sign = dot(n,outward);
    if (!isfinite(sign) || sign == 0 || m->nf == m->face_capacity) return false;
    m->faces[m->nf++] = sign > 0 ? (zm_triangle){a-1,b-1,c-1}
                                 : (zm_triangle){a-1,c-1,b-1};
    return true;
}

static size_t offset(const run *r, unsigned bits)
{
    size_t d = 0;
    for (int k = 0; k < 3; ++k)
        if (bits & (1u<<k)) d += r->stride[k];
    return d;
}

static size_t hit(run *r, size_t base, unsigned a, unsigned b)
{
    zm_node *nodes = r->g.nodes;
    size_t i = base+offset(r,a), j = base+offset(r,b);
    size_t *id = &nodes[i < j ? i : j].id[a^b];
    double x = -nodes[i].value, y = nodes[j].value;
    if (y == 0) id = &nodes[j].id[0];
    if (*id) return *id;
    double scale = fmax(x,y);
    double t = (x/scale)/(x/scale+y/scale);
    V p = position(r,i), q = position(r,j);
    V point = y == 0 ? q : add(p,mul(sub(q,p),t));
    zm_sample s = r->g.field(point,r->g.data);
    if (!isfinite(s.value)) return 0;
    zm_vertex v = {point,unit(s.gradient)};
    return vertex(r->m,v,id) ? *id : 0;
}

static bool tetra(run *r, size_t base, unsigned u, unsigned v)
{
    unsigned corners[] = {0,u,v,7}, in[4], out[4], ni = 0, no = 0;
    for (int k = 0; k < 4; ++k) {
        unsigned c = corners[k];
        if (r->g.nodes[base+offset(r,c)].value < 0) in[ni++] = c;
        else out[no++] = c;
    }
    if (!ni || !no) return true;
    V dir = sub(position(r,base+offset(r,out[0])),position(r,base+offset(r,in[0])));
    size_t ids[4];
    for (unsigned i = 0; i < ni; ++i)
        for (unsigned j = 0; j < no; ++j)
            ids[i*no+j] = hit(r,base,in[i],out[j]);
    if (!triangle(r->m,ids[0],ids[1],ids[2],dir)) return false;
    return ni != 2 || triangle(r->m,ids[1],ids[3],ids[2],dir);
}

static bool march_cell(run *r, size_t base)
{
    static const unsigned ring[] = {1,3,2,6,4,5,1};
    for (int k = 0; k < 6; ++k)
        if (!tetra(r,base,ring[k],ring[k+1])) return false;
    return true;
}

/* Refine Hermite data on primal edges before fitting a dual vertex. */
static bool hermite(run *r, size_t a, size_t b, zm_vertex *v)
{
    V lo = position(r,a), hi = position(r,b);
    bool inside = r->g.nodes[a].value < 0;
    for (int i = 0; i < 48; ++i) {
        V p = add(lo,mul(sub(hi,lo),0.5));
        zm_sample s = r->g.field(p,r->g.data);
        if (!isfinite(s.value)) return false;
        *v = (zm_vertex){p,unit(s.gradient)};
        if (s.value == 0) break;
        if ((s.value < 0) == inside) lo = p;
        else hi = p;
    }
    return valid(v->n);
}

static bool changes(run *r, size_t a, size_t b)
{
    return (r->g.nodes[a].value < 0) != (r->g.nodes[b].value < 0);
}

static bool dual_cell(run *r, size_t base)
{
    zm_vertex planes[12];
    size_t count = 0;
    V sum = {0};
    for (unsigned k = 0; k < 3; ++k) {
        for (unsigned c = 0; c < 8; ++c) {
            if (c & (1u<<k)) continue;
            size_t a = base+offset(r,c), b = a+r->stride[k];
            if (!changes(r,a,b)) continue;
            if (!hermite(r,a,b,&planes[count])) return false;
            sum = add(sum,planes[count++].n);
        }
    }
    if (!count) return true;
    V lo = position(r,base), hi = position(r,base+offset(r,7)), p;
    if (!zm_qef(planes,count,lo,hi,&p)) return false;
    return vertex(r->m,(zm_vertex){p,unit(sum)},&r->g.nodes[base].id[0]);
}

static bool stitch(run *r, size_t i)
{
    zm_node *nodes = r->g.nodes;
    for (int k = 0; k < 3; ++k) {
        size_t j = i+r->stride[k];
        if (!changes(r,i,j)) continue;
        size_t u = r->stride[(k+1)%3], v = r->stride[(k+2)%3];
        size_t a = nodes[i].id[0], b = nodes[i-u].id[0];
        size_t c = nodes[i-u-v].id[0], d = nodes[i-v].id[0];
        V dir = sub(position(r,j),position(r,i));
        if (nodes[i].value >= 0) dir = mul(dir,-1);
        if (!triangle(r->m,a,b,c,dir) || !triangle(r->m,a,c,d,dir)) return false;
    }
    return true;
}

static bool visit(run *r, bool (*cell)(run *,size_t))
{
    size_t n = r->g.cells;
    for (size_t z = 0; z < n; ++z)
        for (size_t y = 0; y < n; ++y)
            for (size_t x = 0; x < n; ++x)
                if (!cell(r,x+y*r->stride[1]+z*r->stride[2])) return false;
    return true;
}

static bool extract(zm_grid g, zm_mesh *m, bool dual)
{
    run r = {.g=g,.m=m};
    if (!storage(&r)) return false;
    m->nv = m->nf = 0;
    if (!sample_grid(&r)) return false;
    if (visit(&r,dual ? dual_cell : march_cell) && (!dual || visit(&r,stitch))) return true;
    m->nv = m->nf = 0;
    return false;
}

bool zm_march(zm_grid g, zm_mesh *m) { return extract(g,m,false); }
bool zm_dual(zm_grid g, zm_mesh *m) { return extract(g,m,true); }
