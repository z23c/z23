// SPDX-License-Identifier: Apache-2.0
#include "zstr_internal.h"
#include <string.h>

static bool nonnegative(double x)
{
    return isfinite(x) && x >= 0;
}

static bool valid_q(quat q)
{
    return fabs(q.w*q.w + dot(q.v,q.v) - 1) <= 1e-9;
}

static bool valid_frame(const zstr_frame *f)
{
    return valid_q(f->q) && finite_vec(f->angular_velocity)
        && nonnegative(f->inv_inertia) && isfinite(f->length)
        && f->length > 0 && isfinite(f->length*f->length)
        && f->length*f->length > 0 && isfinite(1/(f->length*f->length))
        && dot(f->rest,f->rest) <= 4;
}

static bool valid_particle(const zstr_particle *p)
{
    return finite_vec(p->pos) && finite_vec(p->vel) && nonnegative(p->inv_mass);
}

static bool valid_rod(const zstr_rod *r)
{
    if (!r || !r->particles || !r->frames || r->count < 2
        || r->count > SIZE_MAX/sizeof(zstr_frame))
        return false;
    if (!nonnegative(r->radius) || !nonnegative(r->alpha_stretch)
        || !nonnegative(r->alpha_bend) || !nonnegative(r->alpha_twist))
        return false;
    for (size_t i=0; i<r->count; ++i) {
        const zstr_particle *p = &r->particles[i];
        if (!valid_particle(p))
            return false;
        if (i+1 < r->count && !valid_frame(&r->frames[i]))
            return false;
    }
    return true;
}

static bool valid_target(const zstr_scene *s)
{
    return finite_vec(s->root) && finite_vec(s->orientation.v)
        && isfinite(s->orientation.w) && (!s->attach || valid_q(s->orientation));
}

static bool valid_scene(const zstr_scene *s)
{
    if (!s || !s->iterations || !s->substeps || !isfinite(s->dt) || s->dt <= 0)
        return false;
    double h = s->dt/s->substeps;
    return h*h > 0 && isfinite(1/(h*h)) && isfinite(h*h)
        && finite_vec(s->gravity) && finite_vec(s->wind)
        && nonnegative(s->normal_drag) && nonnegative(s->tangent_drag)
        && valid_target(s);
}

static bool valid_capsule(const zstr_capsule *c)
{
    return finite_vec(c->a) && finite_vec(c->b) && finite_vec(c->velocity_a)
        && finite_vec(c->velocity_b) && nonnegative(c->radius)
        && nonnegative(c->friction);
}

bool zstr_valid(const zstr_rod *r, const zstr_scene *s)
{
    if (!valid_rod(r) || !valid_scene(s))
        return false;
    if (s->wind_offsets)
        for (size_t i=0; i<r->count; ++i)
            if (!finite_vec(s->wind_offsets[i]))
                return false;
    if (s->capsule_count > SIZE_MAX/sizeof(zstr_capsule) || (s->capsule_count && !s->capsules))
        return false;
    for (size_t i=0; i<s->capsule_count; ++i) {
        const zstr_capsule *c = &s->capsules[i];
        if (!valid_capsule(c))
            return false;
    }
    return true;
}

// SHA3-256, absorbing complete 64-bit words in little-endian lane order.
typedef struct { uint64_t a[25]; unsigned used; } sponge;

static uint64_t rotate(uint64_t a, unsigned n)
{
    return (a << n) | (a >> (64-n));
}

static void permute(uint64_t a[25])
{
    static const unsigned rho[24] = {
        1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44
    };
    static const unsigned pi[24] = {
        10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1
    };
    unsigned lfsr = 1;
    for (unsigned round=0; round<24; ++round) {
        uint64_t c[5];
        for (unsigned i=0; i<5; ++i)
            c[i] = a[i]^a[i+5]^a[i+10]^a[i+15]^a[i+20];
        for (unsigned i=0; i<25; ++i)
            a[i] ^= c[(i+4)%5]^rotate(c[(i+1)%5],1);
        uint64_t t = a[1];
        for (unsigned i=0; i<24; ++i) {
            uint64_t old = a[pi[i]];
            a[pi[i]] = rotate(t,rho[i]);
            t = old;
        }
        for (unsigned row=0; row<25; row+=5) {
            memcpy(c,a+row,sizeof c);
            for (unsigned i=0; i<5; ++i)
                a[row+i] = c[i] ^ (~c[(i+1)%5] & c[(i+2)%5]);
        }
        for (unsigned i=0; i<7; ++i) {
            a[0] ^= (uint64_t)(lfsr&1) << ((1u<<i)-1);
            lfsr = ((lfsr<<1) ^ ((lfsr>>7)*0x71)) & 255;
        }
    }
}

static void absorb(sponge *s, uint64_t word)
{
    s->a[s->used++] ^= word;
    if (s->used == 17) {
        permute(s->a);
        s->used = 0;
    }
}

static void scalar(sponge *s, double x)
{
    uint64_t bits;
    static_assert(sizeof bits == sizeof x);
    memcpy(&bits,&x,sizeof bits);
    absorb(s,bits);
}

static void vector(sponge *s, vec v)
{
    scalar(s,v.x);
    scalar(s,v.y);
    scalar(s,v.z);
}

uint64_t zstr_digest(const zstr_rod *r)
{
    if (!valid_rod(r))
        return 0;
    sponge s = {0};
    absorb(&s,r->count);
    scalar(&s,r->radius);
    scalar(&s,r->alpha_stretch);
    scalar(&s,r->alpha_bend);
    scalar(&s,r->alpha_twist);
    for (size_t i=0; i<r->count; ++i) {
        const zstr_particle *p = &r->particles[i];
        vector(&s,p->pos);
        vector(&s,p->vel);
        scalar(&s,p->inv_mass);
    }
    for (size_t i=0; i+1<r->count; ++i) {
        const zstr_frame *f = &r->frames[i];
        scalar(&s,f->q.w);
        vector(&s,f->q.v);
        vector(&s,f->angular_velocity);
        scalar(&s,f->length);
        scalar(&s,f->inv_inertia);
        vector(&s,f->rest);
    }
    s.a[s.used] ^= 6;
    s.a[16] ^= UINT64_C(1)<<63;
    permute(s.a);
    return s.a[0];
}
