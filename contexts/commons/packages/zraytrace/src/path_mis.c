/* SPDX-License-Identifier: Apache-2.0 */
#include "vector.h"

static double peak(const zrt_vec a)
{
    return fmax(a[0], fmax(a[1], a[2]));
}

static bool valid_material(const zrt_material *m)
{
    if (!color(m->emission)) return false;
    if (m->kind == ZRT_GLASS) return m->ior >= 1 && m->ior <= 4;
    if (m->kind == ZRT_DIFFUSE) return true;
    return m->kind <= ZRT_GGX_DIELECTRIC && m->roughness >= .02 && m->roughness <= 1;
}

bool zrt_path_init(zrt_path_scene *s, const zrt_bvh *b, const zrt_material *m,
                   size_t count, const zrt_vec env)
{
    if (!s) return false;
    *s = (zrt_path_scene){0};
    if (!ready(b) || !m || count != b->count || !color(env)) return false;
    for (size_t i = 0; i < count; ++i) {
        if (!valid_material(m+i) || peak(b->triangles[i].rgb) > 1) return false;
        if (peak(m[i].emission) > 0) s->lights[s->count++] = i;
    }
    memcpy(s->environment,env,sizeof s->environment);
    s->tree = b;
    s->materials = m;
    return true;
}

/* Independently rotated radical inverses. Reset the rotation stream for
 * each sample, reserving six dimensions per vertex regardless of branches. */
static double sample(unsigned i, unsigned dim, uint64_t *state)
{
    static const unsigned bases[] = {
        2,3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,
        59,61,67,71,73,79,83,89,97,101,103,107,109,113,127,131,
        137,139,149,151,157,163,167,173,179,181,191,193,197,199,211,223
    };
    unsigned base = bases[dim];
    unsigned multiplier = 1+(unsigned)((*state>>32)%(base-1));
    double x = 0, f = 1;
    while (i) {
        f /= base;
        x += f*((i%base)*multiplier%base);
        i /= base;
    }
    *state = *state*UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
    uint32_t bits = (uint32_t)(((*state>>18)^*state)>>27);
    unsigned rot = (unsigned)(*state>>59);
    x += ((bits>>rot) | (bits<<((32-rot)&31)))*0x1p-32;
    return x-floor(x);
}

static double reflectance(double f0, double cosine)
{
    double x = 1-fmin(1,cosine);
    return f0+(1-f0)*x*x*x*x*x;
}

double zrt_glass(const zrt_vec d, const zrt_vec n, double eta, zrt_vec out)
{
    double c = fmin(1,-dot(d,n));
    double disc = 1-eta*eta*(1-c*c);
    if (disc <= 0) {
        add_scaled(out,d,n,2*c);
        return 1;
    }
    for (int k = 0; k < 3; ++k) out[k] = eta*d[k]+(eta*c-sqrt(disc))*n[k];
    double r = (eta-1)/(eta+1);
    return eta == 1 ? 0 : reflectance(r*r,eta > 1 ? sqrt(disc) : c);
}

static double geometry(const zrt_triangle *t, zrt_vec normal)
{
    zrt_vec e, f;
    add_scaled(e,t->b,t->a,-1);
    add_scaled(f,t->c,t->a,-1);
    cross(normal,e,f);
    double area = .5*sqrt(dot(normal,normal));
    unit(normal,normal);
    return area;
}

typedef struct {
    const zrt_triangle *tri;
    const zrt_material *mat;
    zrt_hit hit;
    zrt_vec incoming;
} vertex;

static double masking(double c, double a2)
{
    return 2*c/(c+sqrt(a2+(1-a2)*c*c));
}

/* Return solid-angle density and write BSDF times projected cosine. */
static double evaluate(const vertex *v, const zrt_vec l, zrt_vec value)
{
    const double *n = v->hit.normal;
    double nl = dot(n,l), nv = -dot(n,v->incoming);
    if (nl <= 0 || nv <= 0) return 0;
    if (v->mat->kind == ZRT_DIFFUSE) {
        for (int k = 0; k < 3; ++k) value[k] = v->tri->rgb[k]*nl/pi;
        return nl/pi;
    }
    zrt_vec h;
    add_scaled(h,l,v->incoming,-1);
    if (!unit(h,h)) return 0;
    double nh = fmin(1,dot(n,h)), vh = dot(l,h);
    if (nh <= 0 || vh <= 0) return 0;
    double a2 = pow(v->mat->roughness,4);
    double q = 1+(a2-1)*nh*nh;
    double distribution = a2/(pi*q*q);
    double scale = distribution*masking(nl,a2)*masking(nv,a2)/(4*nv);
    for (int k = 0; k < 3; ++k) {
        double f0 = v->mat->kind == ZRT_GGX_METAL ? v->tri->rgb[k] : v->tri->f0;
        value[k] = scale*reflectance(f0,vh);
    }
    return distribution*nh/(4*vh);
}

static double light_pdf(const zrt_path_scene *s, const zrt_triangle *t,
                        const zrt_vec dir, double distance)
{
    zrt_vec normal;
    double area = geometry(t,normal);
    double cosine = fabs(dot(normal,dir));
    return cosine > 0 ? distance*distance/(s->count*area*cosine) : 0;
}

static void direct(const zrt_path_scene *s, const vertex *v, const double u[6],
                   const zrt_vec weight, zrt_vec sum)
{
    size_t id = s->lights[(size_t)(u[0]*s->count)];
    const zrt_triangle *t = s->tree->triangles+id;
    double a = sqrt(u[1]), b = a*u[2];
    zrt_ray shadow = {.t_min=eps};
    memcpy(shadow.origin,v->hit.pos,sizeof shadow.origin);
    for (int k = 0; k < 3; ++k)
        shadow.dir[k] = (1-a)*t->a[k]+(a-b)*t->b[k]+b*t->c[k]-shadow.origin[k];
    double dist = sqrt(dot(shadow.dir,shadow.dir));
    shadow.t_max = dist-eps;
    if (dist <= 2*eps || dist > far_m || !unit(shadow.dir,shadow.dir)) return;
    zrt_vec value;
    double p = evaluate(v,shadow.dir,value);
    double q = light_pdf(s,t,shadow.dir,dist);
    if (!p || !q || zrt_bvh_occluded(s->tree,&shadow)) return;
    for (int k = 0; k < 3; ++k)
        sum[k] += weight[k]*value[k]*s->materials[id].emission[k]/(p+q);
}

static void transmit(const vertex *v, double u, zrt_vec dir, zrt_vec weight)
{
    zrt_vec outward;
    geometry(v->tri,outward);
    double eta = dot(outward,v->incoming) < 0 ? 1/v->mat->ior : v->mat->ior;
    double f = zrt_glass(v->incoming,v->hit.normal,eta,dir);
    if (u < f) {
        add_scaled(dir,v->incoming,v->hit.normal,-2*dot(v->incoming,v->hit.normal));
        return;
    }
    for (int k = 0; k < 3; ++k) weight[k] *= eta*eta*v->tri->rgb[k];
}

static double scatter(const vertex *v, double u, double w, zrt_vec dir, zrt_vec weight)
{
    const double *n = v->hit.normal;
    zrt_vec axis = {0}, x, y, h;
    axis[fabs(n[0]) < .9 ? 0 : 1] = 1;
    cross(x,axis,n);
    unit(x,x);
    cross(y,n,x);
    bool diffuse = v->mat->kind == ZRT_DIFFUSE;
    double a2 = diffuse ? 1 : pow(v->mat->roughness,4);
    double c = sqrt((1-u)/(1-u+a2*u)), r = sqrt(fmax(0,1-c*c));
    for (int k = 0; k < 3; ++k)
        h[k] = c*n[k]+r*(x[k]*cos(2*pi*w)+y[k]*sin(2*pi*w));
    if (diffuse) memcpy(dir,h,sizeof h);
    else {
        double vh = -dot(v->incoming,h);
        if (vh <= 0) return 0;
        add_scaled(dir,v->incoming,h,2*vh);
    }
    zrt_vec value;
    double pdf = evaluate(v,dir,value);
    if (pdf > 0)
        for (int k = 0; k < 3; ++k) weight[k] *= value[k]/pdf;
    return pdf;
}

static void emission(const zrt_path_scene *s, const vertex *v, double prev,
                     const zrt_vec weight, zrt_vec sum)
{
    if (!peak(v->mat->emission)) return;
    double balance = prev ? prev/(prev+light_pdf(s,v->tri,v->incoming,v->hit.t)) : 1;
    for (int k = 0; k < 3; ++k) sum[k] += weight[k]*balance*v->mat->emission[k];
}

static void path(const zrt_path_scene *s, zrt_ray ray, unsigned i, uint64_t seed, zrt_vec sum)
{
    zrt_vec weight = {1,1,1};
    double prev = 0;
    for (unsigned depth = 0; depth <= 8; ++depth) {
        vertex v;
        if (!zrt_trace_closest(s->tree,&ray,&v.hit)) {
            for (int k = 0; k < 3; ++k) sum[k] += weight[k]*s->environment[k];
            return;
        }
        v.tri = s->tree->triangles+v.hit.tri_idx;
        v.mat = s->materials+v.hit.tri_idx;
        unit(v.incoming,ray.dir);
        emission(s,&v,prev,weight,sum);
        if (depth == 8) return;
        double u[6];
        for (unsigned j = 0; j < 6; ++j) u[j] = sample(i,6*depth+j,&seed);
        ray = (zrt_ray){.t_min=eps,.t_max=far_m};
        memcpy(ray.origin,v.hit.pos,sizeof ray.origin);
        if (v.mat->kind == ZRT_GLASS) {
            transmit(&v,u[3],ray.dir,weight);
            prev = 0;
        } else {
            if (s->count) direct(s,&v,u,weight,sum);
            prev = scatter(&v,u[3],u[4],ray.dir,weight);
            if (!prev) return;
        }
        if (depth >= 3) {
            double survival = fmin(.95,peak(weight));
            if (u[5] >= survival) return;
            for (int k = 0; k < 3; ++k) weight[k] /= survival;
        }
    }
}

bool zrt_path_trace(const zrt_path_scene *s, const zrt_ray *ray, unsigned spp,
                    uint64_t seed, zrt_vec rgb)
{
    if (!rgb) return false;
    memset(rgb,0,sizeof(zrt_vec));
    if (!s || !ready(s->tree) || !s->materials || !valid_ray(ray) ||
        !spp || spp > ZRT_MAX_SPP) return false;
    zrt_vec sum = {0};
    for (unsigned i = 0; i < spp; ++i) path(s,*ray,i,seed,sum);
    if (!isfinite(peak(sum)) || !isfinite(sum[0]+sum[1]+sum[2])) return false;
    for (int k = 0; k < 3; ++k) rgb[k] = sum[k]/spp;
    return true;
}
