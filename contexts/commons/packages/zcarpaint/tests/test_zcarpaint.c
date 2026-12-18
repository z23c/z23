/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcarpaint/zcarpaint.h"
#include <inttypes.h>
#include <stdio.h>
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <math.h>
#include <stddef.h>
#include <string.h>

typedef zcarpaint_vec vec;
typedef zcarpaint_rgb rgb;
typedef zcarpaint_material material;
static const double pi = 3.14159265358979323846;
static const vec up = {0,0,1};
static const material sample = {
    .color = {0.85,0.55,0.23}, .sigma_a = {0.08,0.4,1.5},
    .metallic = 0.7, .roughness = 0.34, .flake_weight = 0.25,
    .flake_roughness = 0.053, .flake_spread = 0.45, .seed = 1234,
    .clearcoat = 1, .coat_ior = 1.5, .coat_roughness = 0.15, .thickness = 0.7
};

static uint64_t digest = UINT64_C(14695981039346656037);

static rgb eval(material p, vec i, vec o)
{
    rgb c;
    assert(zcarpaint_eval(&p,i,o,&c));
    assert(c.r >= 0 && c.g >= 0 && c.b >= 0);
    assert(isfinite(c.r) && isfinite(c.g) && isfinite(c.b));
    return c;
}

static void record(rgb c)
{
    double channels[] = {c.r,c.g,c.b};
    for (int k = 0; k < 3; ++k)
        digest = (digest ^ (uint64_t)llround(channels[k]*1e7))*UINT64_C(1099511628211);
}

static void same(rgb a, rgb b)
{
    assert(fabs(a.r-b.r) < 1e-11);
    assert(fabs(a.g-b.g) < 1e-11);
    assert(fabs(a.b-b.b) < 1e-11);
}

static vec direction(double z, double phi)
{
    double r = sqrt(1-z*z);
    return (vec){r*cos(phi), r*sin(phi), z};
}

static void bare(void)
{
    material p = sample;
    p.clearcoat = p.flake_weight = 0;
    double a2 = p.roughness*p.roughness;
    for (int k = 0; k <= 10; ++k) {
        p.metallic = k/10.0;
        double z = 0.1+0.08*k;
        vec i = direction(z,0), o = {-i.x,0,z};
        double g = 2*z/(z+sqrt(z*z+a2*(1-z*z)));
        double spec = g*g/(4*z*z*pi*a2);
        double edge = pow(1-z,5);
        double scale = (1-p.metallic)/pi + p.metallic*spec*(1-edge);
        double bias = p.metallic*spec*edge;
        same(eval(p,i,o),(rgb){scale*p.color.r+bias, scale*p.color.g+bias,
                               scale*p.color.b+bias});
    }
}

static void symmetry(void)
{
    material p = sample;
    for (int k = 1; k <= 512; ++k) {
        vec i = direction(k/512.0,k*1.7);
        vec o = direction((1+k*73%512)/512.0,k*0.31);
        p.seed = k;
        p.clearcoat = (k%5)/4.0;
        rgb c = eval(p,i,o);
        same(c,eval(p,o,i));
        record(c);
    }
    p.flake_weight = 1;
    p.clearcoat = 0;
    rgb a = eval(p,up,up);
    ++p.seed;
    assert(fabs(a.r-eval(p,up,up).r) > 1e-6);
}

static void refraction(void)
{
    material p = sample;
    p.thickness = 0;
    p.flake_weight = 0;
    p.metallic = 1;
    vec i = {0.6,0,0.8}, o = {-0.6,0,0.8};
    vec a = {0.4,0,sqrt(0.84)}, b = {-0.4,0,sqrt(0.84)};
    material bare_p = p;
    bare_p.clearcoat = 0;
    rgb bottom = eval(bare_p,a,b), full = eval(p,i,o);
    double rs = (0.8-1.5*a.z)/(0.8+1.5*a.z);
    double rp = (1.2-a.z)/(1.2+a.z);
    double f = (rs*rs+rp*rp)/2;
    double transmission = (1-f)*(1-f)/2.25;
    assert(fabs((full.r-full.b)-transmission*(bottom.r-bottom.b)) < 1e-11);
}

static void absorption(void)
{
    material p = sample;
    p.color = (rgb){1,1,1};
    p.metallic = p.flake_weight = 0;
    double prior = 1, ratio = 1;
    for (int k = 0; k < 10; ++k) {
        double z = 1-0.1*k;
        vec v = direction(z,0);
        double t = sqrt(1-(1-z*z)/(p.coat_ior*p.coat_ior));
        material black = p, clear = p;
        black.color = (rgb){0,0,0};
        clear.thickness = 0;
        double coat = eval(black,v,v).r;
        double scale = eval(clear,v,v).r-coat;
        rgb f = eval(p,v,v);
        double red = (f.r-coat)/scale, blue = (f.b-coat)/scale;
        assert(fabs(red-exp(-2*p.sigma_a.r*p.thickness/t)) < 1e-11);
        assert(fabs(blue-exp(-2*p.sigma_a.b*p.thickness/t)) < 1e-11);
        assert(red < prior && blue/red < ratio);
        prior = red;
        ratio = blue/red;
    }
}

static void furnace(material p, double z)
{
    enum { rows = 96, cols = 192 };
    vec i = direction(z,0.37);
    rgb sum = {0};
    for (int j = 0; j < rows; ++j) {
        double mu = (j+0.5)/rows;
        for (int k = 0; k < cols; ++k) {
            rgb f = eval(p,i,direction(mu,2*pi*(k+0.5)/cols));
            double area = mu*2*pi/(rows*cols);
            sum.r += f.r*area;
            sum.g += f.g*area;
            sum.b += f.b*area;
        }
    }
    assert(sum.r <= 1 && sum.g <= 1 && sum.b <= 1);
    if (p.seed == 6 && z == 0.001)
        same(sum,(rgb){0});
    if (z == 1)
        assert(sum.r > 0);
    record(sum);
}

static void sweep(void)
{
    material p = sample;
    p.color = (rgb){1,1,1};
    p.thickness = 0;
    p.flake_roughness = 0.19;
    p.coat_roughness = 0.21;
    for (int k = 0; k < 27; ++k) {
        p.metallic = (k%3)*0.5;
        p.flake_weight = (k/3%3)*0.5;
        p.clearcoat = (k/9)*0.5;
        p.coat_ior = 1.2+0.6*(k%3);
        p.seed = k;
        furnace(p,1);
        furnace(p,0.45);
        furnace(p,0.001);
    }
}

/* Sample the narrow mirror peak by inverting the GGX slope CDF. */
static void endpoints(void)
{
    material p = sample;
    p.color = (rgb){1,1,1};
    p.metallic = 1;
    p.flake_weight = p.flake_spread = 0;
    p.roughness = p.coat_roughness = p.thickness = 0;
    for (int eta = 1; eta <= 3; eta += 2) {
        p.coat_ior = eta;
        double integral = 0;
        for (int k = 0; k < 8192; ++k) {
            double u = (k+0.5)/8192;
            double slope2 = 0.0001*u/(1-u);
            double mu = (1-slope2)/(1+slope2);
            if (mu <= 0)
                continue;
            double jac = 2*0.0001/pow(1-u+0.0001*u,2);
            integral += eval(p,up,direction(mu,0)).r*mu*2*pi*jac/8192;
        }
        assert(integral > 0.75 && integral <= 1);
        vec grazing = direction(1e-14,0.5);
        same(eval(p,up,grazing),eval(p,grazing,up));
        p.roughness = p.flake_roughness = p.coat_roughness = 1;
        furnace(p,1e-12);
        p.roughness = p.coat_roughness = 0;
    }
}

static void guards(void)
{
    material p = sample;
    rgb out = {1,2,3};
    assert(!zcarpaint_eval(NULL,up,up,&out));
    assert(!zcarpaint_eval(&p,up,up,NULL));
    assert(!zcarpaint_eval(&p,(vec){0},up,&out));
    assert(!zcarpaint_eval(&p,up,(vec){NAN,1,1},&out));
    assert(!zcarpaint_eval(&p,up,(vec){0,0,-1},&out));
    p.thickness = DBL_MAX;
    assert(!zcarpaint_eval(&p,up,up,&out));
    p.thickness = NAN;
    assert(!zcarpaint_eval(&p,up,up,&out));
    same(out,(rgb){1,2,3});
    p = sample;
    assert(zcarpaint_eval(&p,up,up,&p.color));
    same(p.color,eval(sample,up,up));
    same(eval(sample,(vec){DBL_MAX,0,DBL_MAX},up),eval(sample,(vec){1,0,1},up));
    p.coat_ior = 1;
    p.thickness = 0;
    (void)eval(p,up,direction(4*DBL_MIN,0.5));
}

static rgb spatial(const zcp_material *p, zcp_surface s)
{
    rgb c;
    assert(zcp_eval_surface(p,&s,&c));
    assert(isfinite(c.r) && c.r >= 0 && isfinite(c.g) && c.g >= 0);
    assert(isfinite(c.b) && c.b >= 0);
    return c;
}

static void spatial_furnace(void)
{
    enum { rows = 96, cols = 192 };
    for (int id = 0; id < ZCP_PRESET_COUNT; ++id) {
        zcp_material p;
        assert(zcp_get_preset(id,&p));
        for (int k = 0; k < 12; ++k) {
            double mu = k == 0 ? 0.0001 : k/11.0;
            zcp_surface s = {direction(mu,k*0.51),up,k*0.019,-k*0.043,
                             (k%3)*0.08/p.flake_scale};
            rgb sum = {0};
            for (int j = 0; j < rows; ++j) {
                double z = (j+0.5)/rows;
                for (int l = 0; l < cols; ++l) {
                    s.wo = direction(z,2*pi*(l+0.5)/cols);
                    rgb f = spatial(&p,s);
                    if (l == j)
                        same(f,spatial(&p,(zcp_surface){s.wo,s.wi,s.u,s.v,s.footprint}));
                    double area = z*2*pi/(rows*cols);
                    sum.r += area*f.r;
                    sum.g += area*f.g;
                    sum.b += area*f.b;
                }
            }
            assert(sum.r <= 1 && sum.g <= 1 && sum.b <= 1);
            record(sum);
        }
    }
}

static void fresnel_flop(void)
{
    double previous = -1;
    for (int k = 0; k <= 64; ++k) {
        double f;
        assert(zcp_clearcoat_fresnel(1.5,1-k/64.0,&f));
        assert(f > previous);
        previous = f;
    }
    double normal;
    assert(zcp_clearcoat_fresnel(1.5,1,&normal));
    assert(fabs(normal-0.04) < 1e-14 && previous == 1);
    zcp_material p;
    assert(zcp_get_preset(ZCP_CHAMELEON_TEAL_VIOLET,&p));
    rgb facing = spatial(&p,(zcp_surface){up,up,0.3,0.7,1});
    rgb grazing = spatial(&p,(zcp_surface){up,direction(0.01,0.7),0.3,0.7,1});
    assert(facing.g > facing.r && grazing.r > grazing.g && grazing.b > grazing.r);
    p.metallic = p.flake_weight = p.orange_peel = 0;
    p.color_facing = p.color_grazing = (rgb){0.7,0.4,0.4};
    p.sigma_a = (rgb){0.1,0.4,0.4};
    zcp_surface s = {direction(0.7,0.5),direction(0.3,0.8),0,0,0};
    double fi, fo;
    assert(zcp_clearcoat_fresnel(1.5,0.7,&fi));
    assert(zcp_clearcoat_fresnel(1.5,0.3,&fo));
    double path = 1.5/sqrt(1.25+0.7*0.7) + 1.5/sqrt(1.25+0.3*0.3);
    rgb c = spatial(&p,s);
    double expected = (1-fi)*(1-fo)*(0.7*exp(-0.1*p.thickness*path) -
                                       0.4*exp(-0.4*p.thickness*path))/(2.25*pi);
    assert(fabs(c.r-c.g-expected) < 1e-14);
}

static void flake_lod(void)
{
    zcp_material p;
    assert(zcp_get_preset(ZCP_CANDY_RED,&p));
    zcp_flake near;
    assert(zcp_sample_flake(&p,-0.31,0.43,0,&near));
    assert(near.attenuation == 1);
    double previous = 1;
    for (int k = 1; k <= 192; ++k) {
        zcp_flake s;
        assert(zcp_sample_flake(&p,-0.31,0.43,k/(8*p.flake_scale),&s));
        assert(s.attenuation < previous && previous-s.attenuation < 0.09);
        assert(s.coverage == near.coverage && s.normal.x == near.normal.x);
        previous = s.attenuation;
    }
    assert(previous < 0.002);
    double coverage = 0;
    for (int k = 0; k < 8192; ++k) {
        zcp_flake s;
        assert(zcp_sample_flake(&p,(k%128+0.5)/(16*p.flake_scale),
                                (k/128+0.5)/(16*p.flake_scale),0,&s));
        coverage += s.coverage;
        double length = s.normal.x*s.normal.x+s.normal.y*s.normal.y+s.normal.z*s.normal.z;
        assert(fabs(length-1) < 1e-14 && s.coverage >= 0 && s.coverage <= 1);
    }
    assert(fabs(coverage/8192-pi/48) < 0.01);
}

static void spatial_guards(void)
{
    zcp_material p;
    zcp_ubo block, before;
    assert(zcp_get_preset(ZCP_PEARL_WHITE,&p));
    assert(zcp_pack_ubo(&p,&block));
    assert(sizeof block == 96 && alignof(zcp_ubo) == 16 && offsetof(zcp_ubo,seed) == 80);
    assert(block.coat[1] == 1.5f && block.flakes[3] == (float)p.flake_scale);
    assert(block.seed[0] == (uint32_t)p.seed && block.seed[1] == (uint32_t)(p.seed >> 32));
    assert(block.seed[2] == 0 && block.seed[3] == 0);
    before = block;
    assert(!zcp_pack_ubo(NULL,&block) && !zcp_pack_ubo(&p,NULL));
    assert(!zcp_get_preset(ZCP_PRESET_COUNT,&p) && !zcp_get_preset(ZCP_PEARL_WHITE,NULL));
    zcp_surface s = {up,up,0,0,0};
    rgb out = {1,2,3};
    assert(!zcp_eval_surface(&p,&s,NULL) && !zcp_eval_surface(NULL,&s,&out));
    assert(!zcp_eval_surface(&p,NULL,&out));
    s.footprint = INFINITY;
    assert(!zcp_eval_surface(&p,&s,&out));
    zcp_flake f = {up,0.5,1};
    assert(!zcp_sample_flake(&p,NAN,0,0,&f) && f.coverage == 0.5);
    p.color_facing.r = NAN;
    assert(!zcp_pack_ubo(&p,&block) && !zcp_eval_surface(&p,&s,&out));
    p.color_facing.r = 1;
    p.sigma_a.b = INFINITY;
    assert(!zcp_pack_ubo(&p,&block));
    p.sigma_a.b = DBL_MAX;
    assert(!zcp_pack_ubo(&p,&block));
    assert(memcmp(&block,&before,sizeof block) == 0);
    same(out,(rgb){1,2,3});
}

int main(void)
{
    bare();
    symmetry();
    refraction();
    absorption();
    sweep();
    endpoints();
    guards();
    spatial_furnace();
    fresnel_flop();
    flake_lod();
    spatial_guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
