/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "masks.h"

static const double pi = 3.14159265358979323846;

static double beta(zs_scheme s, int n)
{
    if (n == 3) return 3.0/16;
    if (s == ZS_WARREN) return .375/n;
    double a = .375+.25*cos(2*pi/n);
    return (.625-a*a)/n;
}

zs_vec zs_edge(zs_scheme s, zs_vec p, zs_vec q, zs_vec x, zs_vec y, double sharp)
{
    zs_vec mid = mix(p,q,.5);
    return mix(mix(mid,mix(x,y,.5),s ? .25 : .5),mid,fmin(1,sharp));
}

static zs_vec smooth(const zs_star *r, zs_scheme s, bool limit)
{
    int n = r->n;
    zs_vec e = {0}, f = {0};
    for (int i = 0; i < n; ++i) {
        e = add(e,r->neighbor[i]);
        if (!s) f = add(f,r->face[i]);
    }
    if (s) {
        double b = beta(s,n);
        if (limit) b = 1/(n+.375/b);
        return add(scale(r->p,1-n*b),scale(e,b));
    }
    if (limit) {
        return add(scale(r->p,(n-1.0)/(n+5)),
                   scale(add(e,scale(f,2)),2.0/(n*(n+5))));
    }
    return add(scale(r->p,1-2.0/n),scale(add(e,f),1.0/(n*n)));
}

static zs_vec diagonal(const zs_star *, int);

/* One permanent spoke breaks rotational symmetry. Solve the stationary
 * tridiagonal recurrence on the remaining chain with zero end values. */
static zs_vec dart(const zs_star *r, zs_scheme s, int start)
{
    int n = r->n;
    double a = s ? 5 : 7, root = 2/(a+sqrt(a*a-4));
    double b = s ? beta(s,n) : 1.0/(n*n);
    double c = (s ? 8 : 20)*b/(a-2);
    double w[ZS_RING+1] = {0};
    for (int j = 1; j < n; ++j)
        w[j] = c*(1-(pow(root,j)+pow(root,n-j))/(1+pow(root,n)));
    double ends = w[1]+w[n-1];
    double spoke = 2*(b+(s ? ends/8 : (8*b+ends)/12));
    zs_vec p = add(r->p,scale(r->neighbor[start],spoke));
    double total = 1+spoke;
    for (int j = 0; j < n; ++j) {
        int i = (start+j)%n;
        p = add(p,scale(r->neighbor[i],w[j]));
        total += w[j];
        if (!s) {
            double f = (4*b+w[j]+w[j+1])/12;
            p = add(p,scale(diagonal(r,i),f));
            total += f;
        }
    }
    return scale(p,1/total);
}

static zs_vec rule(const zs_star *r, zs_scheme s, double threshold, bool limit)
{
    zs_vec pair = {0};
    int count = 0, start = 0;
    for (int i = 0; i < r->n; ++i) {
        if (r->sharp[i] <= threshold) continue;
        if (++count > 2) return r->p;
        start = i;
        pair = add(pair,r->neighbor[i]);
    }
    if (limit && count == 1) return dart(r,s,start);
    if (count < 2) return smooth(r,s,limit);
    return mix(r->p,scale(pair,.5),limit ? 1.0/3 : .25);
}

zs_vec zs_vertex(const zs_star *r, zs_scheme s)
{
    double sum = 0;
    int count = 0;
    for (int i = 0; i < r->n; ++i) {
        double a = r->sharp[i];
        if (a > 0 && a <= 1) {
            sum += a;
            ++count;
        }
    }
    zs_vec parent = rule(r,s,0,false);
    if (!count) return parent;
    return mix(rule(r,s,1,false),parent,sum/count);
}

static void advance(zs_star *r, zs_scheme s)
{
    int n = r->n;
    zs_vec p = zs_vertex(r,s);
    for (int i = 0; i < n; ++i) {
        int j = (i+n-1)%n;
        if (r->open && (i == 0 || i == n-1))
            r->next[i] = mix(r->p,r->neighbor[i],.5);
        else {
            zs_vec a = s ? r->neighbor[j] : r->face[j];
            zs_vec b = s ? r->neighbor[(i+1)%n] : r->face[i];
            r->next[i] = zs_edge(s,r->p,r->neighbor[i],a,b,r->sharp[i]);
        }
        r->sharp[i] = fmax(0,r->sharp[i]-1);
    }
    for (int i = 0; i < n; ++i) {
        r->neighbor[i] = r->next[i];
        if (!s && i < n-r->open)
            r->face[i] = mix(mix(p,r->face[i],.5),mix(r->next[i],r->next[(i+1)%n],.5),.5);
    }
    r->p = p;
}

static zs_vec sub(zs_vec a, zs_vec b)
{
    return add(a,scale(b,-1));
}

static zs_vec diagonal(const zs_star *r, int i)
{
    zs_vec edges = add(r->neighbor[i],r->neighbor[(i+1)%r->n]);
    return sub(scale(r->face[i],4),add(edges,r->p));
}

/* Left eigenvector coefficient multiplying the two adjacent edge weights. */
static double weight(double theta)
{
    double c = cos(theta);
    return 1.0/(1+c+sqrt((1+c)*(9+c)));
}

static void closed_frame(const zs_star *r, zs_scheme s, zs_sample *o)
{
    double theta = 2*pi/r->n, b = s ? 0 : weight(theta);
    for (int i = 0; i < r->n; ++i) {
        zs_vec e = sub(r->neighbor[i],r->p);
        if (!s) {
            zs_vec d = add(diagonal(r,i),diagonal(r,(i+r->n-1)%r->n));
            e = add(e,scale(sub(d,scale(r->p,2)),b));
        }
        o->u = add(o->u,scale(e,cos(i*theta)));
        o->v = add(o->v,scale(e,sin(i*theta)));
    }
}

/* Sine mode across an open fan, with endpoint terms from the boundary row. */
static void open_frame(const zs_star *r, zs_scheme s, zs_sample *o)
{
    int m = r->n-1;
    zs_vec ends = add(sub(r->neighbor[0],r->p),sub(r->neighbor[m],r->p));
    o->u = sub(r->neighbor[0],r->neighbor[m]);
    if (m == 1) {
        o->v = ends;
        return;
    }
    double theta = pi/m, b = s ? 0 : weight(theta);
    double sum = 0;
    for (int i = 1; i < m; ++i) {
        double a = sin(i*theta);
        o->v = add(o->v,scale(sub(r->neighbor[i],r->p),a));
        sum += a;
    }
    for (int i = 0; !s && i < m; ++i) {
        double a = b*(sin(i*theta)+sin((i+1)*theta));
        o->v = add(o->v,scale(sub(diagonal(r,i),r->p),a));
        sum += a;
    }
    double lambda = s ? .375+.25*cos(theta) : .25+1/(16*b);
    double end = (sin(theta)*(s ? .125 : .0625+b*.25)-sum*.125)/(lambda-.25);
    o->v = add(o->v,scale(ends,end));
}

static bool unit(zs_vec *v)
{
    double a = fmax(fabs(v->x),fmax(fabs(v->y),fabs(v->z)));
    if (!(a > 0)) return false;
    double x = v->x/a, y = v->y/a, z = v->z/a;
    *v = scale((zs_vec){x,y,z},1/sqrt(x*x+y*y+z*z));
    return true;
}

static bool frame(const zs_star *r, zs_scheme s, zs_sample *o)
{
    for (int i = r->open; i < r->n-r->open; ++i)
        if (r->sharp[i] > 0) return false;
    if (r->open) open_frame(r,s,o);
    else closed_frame(r,s,o);
    if (!unit(&o->u) || !unit(&o->v)) return false;
    zs_vec a = o->u, b = o->v;
    o->normal = (zs_vec){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
    return unit(&o->normal);
}

bool zs_evaluate(zs_star *r, zs_scheme s, zs_sample *out)
{
    double depth = 0;
    for (int i = 0; i < r->n; ++i)
        if (isfinite(r->sharp[i])) depth = fmax(depth,r->sharp[i]);
    if (depth > 64) return false;
    zs_vec origin = {0};
    for (int i = 0; i < depth; ++i) {
        /* Keep a shrinking ring local to preserve its tangent directions. */
        origin = add(origin,r->p);
        for (int j = 0; j < r->n; ++j) {
            r->neighbor[j] = sub(r->neighbor[j],r->p);
            if (!s && j < r->n-r->open) r->face[j] = sub(r->face[j],r->p);
        }
        r->p = (zs_vec){0};
        advance(r,s);
    }
    zs_sample o = {.position = add(origin,rule(r,s,0,true))};
    o.regular_frame = frame(r,s,&o);
    *out = o;
    return true;
}
