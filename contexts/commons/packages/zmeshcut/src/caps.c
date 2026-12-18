/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <float.h>

typedef zm_edge point;

static double turn(point a, point b, point c)
{
    return (b.x-a.x)*(c.y-a.y)-(b.y-a.y)*(c.x-a.x);
}

static zm_status link_edges(cut *c)
{
    point *e=c->edges;
    for (size_t i=0;i<c->len;i++) {
        zm_vec t=sub(e[i].a,e[0].a);
        e[i].x=dot(t,c->u);
        e[i].y=dot(t,c->v);
        if (!isfinite(e[i].x) || !isfinite(e[i].y)) return ZM_RANGE;
        size_t j=0;
        while (j<c->len && (e[j].linked || !same(e[i].b,e[j].a))) j++;
        if (j==c->len) return ZM_TOPOLOGY;
        e[i].next=j;
        e[j].linked=true;
        e[i].active=true;
    }
    return ZM_OK;
}

static double area(point *e, size_t start)
{
    double sum=0;
    size_t i=start;
    do {
        sum+=turn(e[start],e[i],e[e[i].next]);
        i=e[i].next;
    } while (i!=start);
    return sum;
}

static bool between(point a, point b, point p)
{
    return turn(a,b,p)==0 && (p.x-a.x)*(p.x-b.x)<=0 && (p.y-a.y)*(p.y-b.y)<=0;
}

static bool intersects(point a, point b, point p, point q)
{
    if (same(p.a,a.a) || same(p.a,b.a) || same(q.a,a.a) || same(q.a,b.a))
        return false;
    if (between(a,b,p) || between(a,b,q)) return true;
    return (turn(a,b,p)>0)!=(turn(a,b,q)>0) && (turn(p,q,a)>0)!=(turn(p,q,b)>0);
}

static bool visible(const cut *c, point a, point b)
{
    point mid={.x=(a.x+b.x)/2,.y=(a.y+b.y)/2};
    int winding=0;
    for (size_t i=0;i<c->len;i++) {
        point p=c->edges[i], q=c->edges[p.next];
        if (intersects(a,b,p,q)) return false;
        if (p.y<=mid.y && q.y>mid.y && turn(p,q,mid)>0) winding++;
        if (p.y>mid.y && q.y<=mid.y && turn(p,q,mid)<0) winding--;
    }
    return winding==1;
}

/* Duplicate both bridge endpoints so each boundary retains its direction. */
static zm_status bridge(cut *c, size_t hole)
{
    if (c->limit-c->len<2) return ZM_CAPACITY;
    point *e=c->edges;
    double best=INFINITY;
    size_t a=0,b=0,i=hole;
    do {
        for (size_t j=0;j<c->len;j++) {
            double d=hypot(e[i].x-e[j].x,e[i].y-e[j].y);
            if (d>=best || area(e,j)<=0 || !visible(c,e[i],e[j])) continue;
            best=d;
            a=i;
            b=j;
        }
        i=e[i].next;
    } while (i!=hole);
    if (!isfinite(best)) return ZM_TOPOLOGY;
    e[c->len]=e[b];
    e[c->len+1]=e[a];
    e[a].next=c->len++;
    e[b].next=c->len++;
    return ZM_OK;
}

static int orientation(point a, point b, point d)
{
    double det=turn(a,b,d);
    double length=hypot(a.x-b.x,a.y-b.y)+hypot(d.x-b.x,d.y-b.y);
    double tol=32*DBL_EPSILON*length*(length+fabs(b.x)+fabs(b.y));
    return (det>tol)-(det< -tol);
}

static bool inside(point a, point b, point d, point p)
{
    if (same(a.a,p.a) || same(b.a,p.a) || same(d.a,p.a)) return false;
    return orientation(a,b,p)>=0 && orientation(b,d,p)>=0 && orientation(d,a,p)>=0;
}

static bool ear(point *e, size_t i)
{
    point a=e[i], b=e[a.next], d=e[b.next];
    if (orientation(a,b,d)<=0) return false;
    for (size_t j=d.next;j!=i;j=e[j].next)
        if (inside(a,b,d,e[j])) return false;
    return true;
}

static zm_vertex cap_vertex(const cut *c, point a, int sign)
{
    return (zm_vertex){a.a,scale(c->n,sign),a.x,a.y};
}

static zm_status cap(cut *c, point a, point b, point d)
{
    zm_mesh *p=c->pos, *q=c->neg;
    if (p->count==p->capacity || q->count==q->capacity) return ZM_CAPACITY;
    p->faces[p->count++]=(zm_triangle){{cap_vertex(c,a,-1),cap_vertex(c,d,-1),
                                        cap_vertex(c,b,-1)}};
    q->faces[q->count++]=(zm_triangle){{cap_vertex(c,a,1),cap_vertex(c,b,1),
                                        cap_vertex(c,d,1)}};
    p->cap_count++;
    q->cap_count++;
    return ZM_OK;
}

static zm_status triangulate(cut *c, size_t start)
{
    point *e=c->edges;
    size_t i=start, misses=0;
    while (true) {
        size_t j=e[i].next, k=e[j].next;
        if (!ear(e,i)) {
            if (++misses>=c->len) return ZM_TOPOLOGY;
            i=j;
            continue;
        }
        zm_status r=cap(c,e[i],e[j],e[k]);
        if (r) return r;
        e[j].active=false;
        if (e[k].next==i) {
            e[i].active=e[k].active=false;
            return ZM_OK;
        }
        misses=0;
        e[i].next=k;
        i=k;
    }
}

zm_status zm_close(cut *c)
{
    zm_status r=link_edges(c);
    if (r) return r;
    for (size_t i=0;i<c->len;i++) {
        double a=area(c->edges,i);
        if (!isfinite(a)) return ZM_RANGE;
        if (a==0) return ZM_TOPOLOGY;
        if (a<0) {
            r=bridge(c,i);
            if (r) return r;
        }
    }
    for (size_t i=0;i<c->len;i++) {
        if (!c->edges[i].active) continue;
        r=triangulate(c,i);
        if (r) return r;
    }
    return ZM_OK;
}
