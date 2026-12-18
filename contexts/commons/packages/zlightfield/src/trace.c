/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "math3.h"
#include <string.h>

typedef struct {
    zl_ray ray;
    const zl_texel *pixels;
    const double *mip;
    int n;
    zl_vec offset;
    double closest, radius;
} march;

static size_t index_at(zl_vec d, int n)
{
    zl_uv q;
    if (!zl_encode(d,&q)) return SIZE_MAX;
    int x = (int)(q.u*n), y = (int)(q.v*n);
    return (size_t)(y==n?n-1:y)*n+(x==n?n-1:x);
}

static bool intersect(const march *m, size_t k, double lo, double hi, zl_hit *h)
{
    zl_texel p = m->pixels[k];
    double a = lo-m->closest, b = hi-m->closest;
    double near = fmax(0,fmax(a,-b));
    double far = fmax(fabs(a),fabs(b));
    double lower = fmax(0,p.depth-m->ray.thickness);
    double upper = p.depth+m->ray.thickness;
    if (m->radius*m->radius+far*far < lower*lower ||
        m->radius*m->radius+near*near > upper*upper) return false;
    double slope = dot(p.normal,m->ray.direction);
    if (slope>=-1e-12) return false;
    size_t n = m->n;
    zl_vec axis;
    zl_decode((zl_uv){(k%n+0.5)/n,(k/n+0.5)/n},&axis);
    zl_vec delta = sub(mul(axis,p.depth),m->offset);
    double t = dot(delta,p.normal)/slope;
    if (t<=0 || t<lo || t>hi || (h->contributors && t>=h->distance)) return false;
    zl_vec step = mul(m->ray.direction,t);
    zl_vec local = add(m->offset,step);
    double depth = sqrt(dot(local,local));
    if (fabs(depth-p.depth)>m->ray.thickness || index_at(local,m->n)!=k)
        return false;
    *h = (zl_hit){add(m->ray.origin,step),p.normal,p.rgb,t,1};
    return true;
}

/* A great circle curves in equal-area coordinates. Bound each short
   projected arc by its midpoint cell and the adjacent folded cells. */
static bool segment(const march *m, double lo, double hi, bool coarse, zl_hit *h)
{
    double a = lo-m->closest, b = hi-m->closest;
    double far = hypot(m->radius,fmax(fabs(a),fabs(b)));
    double mid = lo+(hi-lo)*0.5;
    int n = coarse ? m->n/4 : m->n;
    size_t k = index_at(add(m->offset,mul(m->ray.direction,mid)),n);
    if (k==SIZE_MAX) return false;
    bool found = false;
    for (int j=-1; j<=1; ++j)
        for (int i=-1; i<=1; ++i) {
            size_t cell = wrapped((int)(k%n)+i,(int)(k/n)+j,n);
            if (coarse) {
                if (far+m->ray.thickness>=m->mip[cell]) return true;
            } else {
                found |= intersect(m,cell,lo,hi,h);
            }
        }
    return found;
}

static zl_hit probe(const zl_volume *v, size_t i, zl_ray ray)
{
    size_t base = i*v->side*v->side;
    march m = {ray,v->atlas+base,v->minimum+base/16,(int)v->side,
               sub(ray.origin,v->centers[i]),0,0};
    m.closest = -dot(m.offset,ray.direction);
    zl_vec perp = cross(m.offset,ray.direction);
    m.radius = sqrt(dot(perp,perp));
    zl_hit hit = {0};
    if (m.radius==0) {
        double split = fmax(0,fmin(ray.limit,m.closest));
        if (split>0 && segment(&m,0,split,false,&hit)) return hit;
        if (split<ray.limit) segment(&m,split,ray.limit,false,&hit);
        return hit;
    }
    double start = atan2(-m.closest,m.radius);
    double end = atan2(ray.limit-m.closest,m.radius);
    int blocks = 1+(int)((end-start)*m.n/2);
    double lo = 0;
    for (int block=1; block<=blocks; ++block) {
        double angle = start+(end-start)*block/blocks;
        double hi = block==blocks ? ray.limit : m.closest+m.radius*tan(angle);
        hi = fmax(lo,fmin(ray.limit,hi));
        if (segment(&m,lo,hi,true,&hit)) {
            for (int j=1; j<=4; ++j) {
                double theta = angle-(end-start)*(4-j)/(4*blocks);
                double t = j==4 ? hi : m.closest+m.radius*tan(theta);
                t = fmax(lo,fmin(hi,t));
                if (segment(&m,lo,t,false,&hit)) return hit;
                lo = t;
            }
        }
        lo = hi;
    }
    return hit;
}

static bool prepare(zl_ray *r)
{
    return bounded(r->origin) && unit(&r->direction) &&
           r->limit>0 && r->limit<=1e30 &&
           r->thickness>=0 && r->thickness<=1e30;
}

zl_hit zl_trace(const zl_volume *v, zl_ray ray)
{
    zl_hit best = {0};
    if (!ready(v) || !prepare(&ray)) return best;
    for (size_t i=0; i<v->count; ++i) {
        zl_hit h = probe(v,i,ray);
        if (h.contributors && (!best.contributors || h.distance<best.distance))
            best = h;
    }
    if (!best.contributors || v->count==1) return best;
    zl_vec sum = {0};
    double weights = 0;
    best.contributors = 0;
    for (size_t i=0; i<v->count; ++i) {
        zl_hit h = probe(v,i,ray);
        if (!h.contributors || h.distance-best.distance>1e-8*(1+best.distance) ||
            dot(h.normal,best.normal)<0.99) continue;
        zl_vec d = sub(ray.origin,v->centers[i]);
        double w = 1/(1+dot(d,d));
        sum = add(sum,mul(h.rgb,w));
        weights += w;
        ++best.contributors;
    }
    best.rgb = mul(sum,1/weights);
    return best;
}

static zl_vec scatter(zl_vec d, zl_vec normal, double rough, double u, double phi)
{
    zl_vec axis = fabs(normal.z)<0.9 ? (zl_vec){0,0,1} : (zl_vec){1,0,0};
    zl_vec x = cross(axis,normal);
    unit(&x);
    zl_vec disk = add(mul(x,cos(phi)),mul(cross(normal,x),sin(phi)));
    zl_vec diffuse = add(mul(normal,sqrt(1-u)),mul(disk,sqrt(u)));
    zl_vec mirror = sub(d,mul(normal,2*dot(normal,d)));
    zl_vec out = add(mul(mirror,1-rough),mul(diffuse,rough));
    unit(&out);
    return out;
}

zl_vec zl_gather(const zl_volume *v, zl_ray ray, zl_vec normal,
                 double rough, unsigned samples, unsigned bounces, double gain)
{
    zl_vec sum = {0};
    if (!ready(v) || !prepare(&ray) || !unit(&normal) ||
        dot(normal,ray.direction)>0 || !(rough>=0 && rough<=1) ||
        !samples || samples>4096 || bounces>32 || !(gain>=0 && gain<=1))
        return sum;
    for (unsigned i=0; i<samples; ++i) {
        zl_ray path = ray;
        zl_vec n = normal;
        double weight = 1.0/samples;
        for (unsigned j=0; j<bounces; ++j) {
            double u = fmod((i+0.5)/samples+j*0.414213562373095,1);
            path.direction = scatter(path.direction,n,rough,u,(i+j)*2.399963229728653);
            zl_hit h = zl_trace(v,path);
            if (!h.contributors) break;
            sum = add(sum,mul(h.rgb,weight));
            n = h.normal;
            path.origin = add(h.position,mul(n,1e-10*(1+h.distance)));
            weight *= gain;
        }
    }
    return sum;
}

static uint64_t fold(uint64_t hash, uint64_t word)
{
    for (unsigned i=0; i<8; ++i) {
        hash = (hash^(word&255))*UINT64_C(1099511628211);
        word >>= 8;
    }
    return hash;
}

uint64_t zl_digest(zl_hit h)
{
    static_assert(sizeof(double)==sizeof(uint64_t));
    double values[] = {h.position.x,h.position.y,h.position.z,
                       h.normal.x,h.normal.y,h.normal.z,
                       h.rgb.x,h.rgb.y,h.rgb.z,h.distance};
    uint64_t hash = fold(UINT64_C(14695981039346656037),h.contributors);
    for (size_t i=0; i<10; ++i) {
        uint64_t bits;
        memcpy(&bits,&values[i],sizeof bits);
        hash = fold(hash,values[i]==0 ? 0 : bits);
    }
    return hash;
}
