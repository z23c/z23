/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zeyeshade/zeyeshade.h"
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(predicate) do { \
    if (!(predicate)) { \
        fprintf(stderr, "line %d: %s\n", __LINE__, #predicate); \
        return false; \
    } \
} while (0)

static zes_sample head_on(void)
{
    return (zes_sample){
        .eye_forward = {0,0,1}, .eye_right = {1,0,0}, .normal = {0,0,1},
        .view_dir = {0,0,1}, .light_dir = {0,0,1}, .light_rgb = {1,1,1},
    };
}

static zrc_vec3 tilt(double deg)
{
    double t = deg*0.017453292519943295;
    return (zrc_vec3){sin(t), 0, cos(t)};
}

static bool parallax(const zes_material *m)
{
    zes_sample s = head_on();
    zes_result r;
    CHECK(zes_evaluate(m, &s, &r) == ZCONTRACT_OK);
    CHECK(r.iris_u == 0.5 && r.iris_v == 0.5);
    double f0 = pow((m->cornea_ior-1)/(m->cornea_ior+1), 2);
    CHECK(fabs(r.cornea_fresnel-f0) < 1e-12);
    double last = r.iris_u;
    for (int deg = 10; deg <= 50; deg += 10) {
        s.view_dir = tilt(deg);
        CHECK(zes_evaluate(m, &s, &r) == ZCONTRACT_OK);
        double sin_t = s.view_dir.x/m->cornea_ior;
        double expected = 0.5 - 0.5*m->iris_depth_m/m->iris_radius_m*
                                 sin_t/sqrt(1.0-sin_t*sin_t);
        CHECK(fabs(r.iris_u-expected) < 1e-12);
        CHECK(r.iris_u < last && r.iris_v == 0.5);
        CHECK(r.albedo_total <= 1.0);
        last = r.iris_u;
    }
    CHECK(r.cornea_fresnel > 1.5*f0);
    s.view_dir = tilt(85);
    CHECK(zes_evaluate(m, &s, &r) == ZCONTRACT_OK);
    CHECK(r.cornea_fresnel > 0.50);
    return true;
}

static bool curved_cap(const zes_material *m)
{
    zes_sample s = head_on();
    s.eye_forward = s.normal = s.view_dir = s.light_dir = (zrc_vec3){0,1,0};
    s.eye_right = (zrc_vec3){0,0,1};
    s.y = 0.47;
    zes_result r;
    CHECK(zes_evaluate(m, &s, &r) == ZCONTRACT_OK);
    double tangent = s.y*m->iris_radius_m/m->cornea_radius_m;
    double normal = sqrt(1.0-tangent*tangent);
    double eta = 1.0/m->cornea_ior;
    double bend = eta*normal - sqrt(1.0-eta*eta*tangent*tangent);
    double height = m->iris_depth_m-m->cornea_radius_m*(1.0-normal);
    double offset = height*bend*tangent/(eta-bend*normal)/m->iris_radius_m;
    CHECK(fabs(r.iris_v-(0.5+0.5*(s.y+offset))) < 1e-12 && r.iris_u == 0.5);
    CHECK(fabs(r.cornea_normal.x-tangent) < 1e-12);

    s = head_on();
    s.view_dir = tilt(75);
    s.light_dir = tilt(-75);
    CHECK(zes_evaluate(m, &s, &r) == ZCONTRACT_OK && r.specular.x > 1);
    s.light_dir = s.view_dir;
    CHECK(zes_evaluate(m, &s, &r) == ZCONTRACT_OK && r.specular.x < 0.01);
    s.x = -0.32;
    zes_material low_ior = *m;
    low_ior.cornea_ior = 1.01;
    CHECK(zes_evaluate(&low_ior, &s, &r) == ZCONTRACT_OK);
    CHECK(r.sclera_weight == 1 && r.cornea_fresnel < 1);
    return true;
}

static bool caustic(const zes_material *m)
{
    zes_sample s = head_on();
    s.light_dir = (zrc_vec3){1,0,0};
    s.x = 0.58;
    zes_result near, far;
    CHECK(zes_evaluate(m, &s, &near) == ZCONTRACT_OK);
    s.x = -s.x;
    CHECK(zes_evaluate(m, &s, &far) == ZCONTRACT_OK);
    CHECK(near.iris_caustic > 0 && far.iris_caustic > 1.5*near.iris_caustic);
    double far_diffuse = far.iris_diffuse.x;
    s.light_dir.x = -s.light_dir.x;
    CHECK(zes_evaluate(m, &s, &far) == ZCONTRACT_OK);
    CHECK(fabs(far.iris_caustic-near.iris_caustic) < 1e-12);
    CHECK(far_diffuse > far.iris_diffuse.x);
    s.light_dir = (zrc_vec3){0,0,-1};
    CHECK(zes_evaluate(m, &s, &far) == ZCONTRACT_OK);
    CHECK(far.iris_caustic == 0 && far.iris_diffuse.x == 0);
    return true;
}

static bool pupil(const zes_material *m)
{
    zes_sample s = head_on();
    zes_result r;
    static const double luminance[] = {0.01, 0.03, 0.1, 0.3, 1, 3, 10};
    double last = m->pupil_max_m;
    s.pupil_dilation = 1;
    for (size_t i = 0; i < sizeof luminance/sizeof luminance[0]; ++i) {
        CHECK(zes_adapt_pupil(luminance[i], 2, &s.pupil_dilation) == ZCONTRACT_OK);
        CHECK(zes_evaluate(m, &s, &r) == ZCONTRACT_OK);
        CHECK(r.pupil_radius_m < last && r.pupil_radius_m > m->pupil_min_m);
        CHECK(r.pupil_mask == 1 && r.iris_diffuse.x < 0.02);
        CHECK(r.iris_diffuse.y < 0.02 && r.iris_diffuse.z < 0.02 && r.specular.x > 1);
        last = r.pupil_radius_m;
    }
    s.light_dir = tilt(5);
    CHECK(zes_evaluate(m, &s, &r) == ZCONTRACT_OK && r.specular.x < 1);
    s.x = 0.45;
    s.pupil_dilation = 1;
    CHECK(zes_evaluate(m, &s, &r) == ZCONTRACT_OK && r.pupil_mask == 1);
    s.pupil_dilation = 0;
    CHECK(zes_evaluate(m, &s, &r) == ZCONTRACT_OK && r.pupil_mask == 0);
    return true;
}

static bool limbus(const zes_material *m)
{
    zes_sample s = head_on();
    zes_result r, dilated;
    s.light_dir = (zrc_vec3){1,0,0};
    double last = 0;
    for (unsigned i = 0; i <= 20; ++i) {
        s.x = 0.86 + 0.02*i;
        s.pupil_dilation = 0;
        CHECK(zes_evaluate(m, &s, &r) == ZCONTRACT_OK);
        CHECK(r.sclera_weight >= last);
        s.pupil_dilation = 1;
        CHECK(zes_evaluate(m, &s, &dilated) == ZCONTRACT_OK);
        CHECK(dilated.sclera_weight == r.sclera_weight);
        last = r.sclera_weight;
    }
    CHECK(r.sclera_weight == 1 && r.iris_diffuse.x == 0);
    CHECK(r.sclera_diffuse.x > r.sclera_diffuse.y && r.sclera_diffuse.y > r.sclera_diffuse.z);
    return true;
}

static bool pupil_at_limbus(zes_material m)
{
    m.cornea_radius_m = 0.020;
    m.iris_depth_m = 0.008;
    m.iris_radius_m = 0.002;
    m.pupil_min_m = 0.0003;
    m.pupil_max_m = 0.0013;
    m.cornea_ior = 1.01;
    zes_sample s = head_on();
    s.x = 1.02;
    s.view_dir = tilt(14.5);
    zes_result r;
    CHECK(zes_evaluate(&m, &s, &r) == ZCONTRACT_OK);
    CHECK(r.sclera_weight > 0 && r.pupil_mask > 0 && r.pupil_mask < 1);
    CHECK(fabs(r.sclera_weight+r.pupil_mask-1.0) < 1e-12 && r.iris_diffuse.x == 0);
    return true;
}

static bool rejected(const zes_material *m, const zes_sample *s, enum zcontract_err want)
{
    zes_result out;
    unsigned char before[sizeof out];
    memset(&out, 0x5a, sizeof out);
    memcpy(before, &out, sizeof out);
    return zes_evaluate(m, s, &out) == want && memcmp(before, &out, sizeof out) == 0;
}

static bool bad_material(zes_material m)
{
    zes_sample s = head_on();
    double *fields[] = {&m.cornea_ior, &m.cornea_roughness, &m.iris_depth_m,
                        &m.cornea_radius_m, &m.iris_radius_m, &m.limbus_width,
                        &m.pupil_min_m, &m.pupil_max_m};
    const double invalid[] = {NAN, INFINITY, -0.01, 3.0};
    for (size_t i = 0; i < sizeof fields/sizeof fields[0]; ++i) {
        double saved = *fields[i];
        for (size_t j = 0; j < sizeof invalid/sizeof invalid[0]; ++j) {
            *fields[i] = invalid[j];
            CHECK(rejected(&m, &s, ZCONTRACT_OUT_OF_RANGE));
        }
        *fields[i] = saved;
    }
    zes_material before;
    memcpy(&before, &m, sizeof before);
    CHECK(zes_material_preset(ZES_PRESET_COUNT, &m) == ZCONTRACT_OUT_OF_RANGE);
    CHECK(memcmp(&m, &before, sizeof m) == 0);
    CHECK(zes_material_preset(ZES_BLUE, NULL) == ZCONTRACT_INVALID_ARG);
    return true;
}

static bool bad_directions(const zes_material *m)
{
    zes_sample s = head_on();
    zrc_vec3 *directions[] = {&s.eye_forward, &s.eye_right, &s.normal, &s.view_dir, &s.light_dir};
    zrc_vec3 invalid[] = {{0}, {2,0,0}, {NAN,0,1}, {0,INFINITY,0}};
    for (size_t i = 0; i < sizeof directions/sizeof directions[0]; ++i) {
        zrc_vec3 saved = *directions[i];
        for (size_t j = 0; j < sizeof invalid/sizeof invalid[0]; ++j) {
            *directions[i] = invalid[j];
            CHECK(rejected(m, &s, ZCONTRACT_OUT_OF_RANGE));
        }
        *directions[i] = saved;
    }
    s.eye_right = s.eye_forward;
    CHECK(rejected(m, &s, ZCONTRACT_OUT_OF_RANGE));
    return true;
}

static bool bad_sample(const zes_material *m)
{
    zes_sample s = head_on();
    CHECK(rejected(NULL, &s, ZCONTRACT_INVALID_ARG));
    CHECK(rejected(m, NULL, ZCONTRACT_INVALID_ARG));
    CHECK(zes_evaluate(m, &s, NULL) == ZCONTRACT_INVALID_ARG);
    s.light_rgb.x = DBL_MAX;
    CHECK(rejected(m, &s, ZCONTRACT_OVERFLOW));
    s.light_rgb.x = INFINITY;
    CHECK(rejected(m, &s, ZCONTRACT_OUT_OF_RANGE));
    s.light_rgb.x = 1.0;
    s.x = 3.1;
    CHECK(rejected(m, &s, ZCONTRACT_OUT_OF_RANGE));
    s.x = 0;
    double invalid[] = {-0.01, 1.01, NAN, INFINITY};
    for (size_t i = 0; i < sizeof invalid/sizeof invalid[0]; ++i) {
        s.pupil_dilation = invalid[i];
        CHECK(rejected(m, &s, ZCONTRACT_OUT_OF_RANGE));
    }
    double dilation = 0.5;
    CHECK(zes_adapt_pupil(0.5, 1, NULL) == ZCONTRACT_INVALID_ARG);
    CHECK(zes_adapt_pupil(NAN, 1, &dilation) == ZCONTRACT_OUT_OF_RANGE);
    CHECK(zes_adapt_pupil(1, INFINITY, &dilation) == ZCONTRACT_OUT_OF_RANGE);
    CHECK(zes_adapt_pupil(1, 0, &dilation) == ZCONTRACT_OK && dilation == 0.5);
    return true;
}

static bool rgb_valid(zrc_vec3 c)
{
    return isfinite(c.x) && isfinite(c.y) && isfinite(c.z) &&
           c.x >= 0 && c.y >= 0 && c.z >= 0;
}

static bool fingerprint(struct zcontract_digest *d, const zes_result *r)
{
    const double scalars[] = {
        r->iris_u, r->iris_v, r->pupil_radius_m, r->pupil_mask, r->sclera_weight,
        r->cornea_fresnel, r->iris_caustic, r->albedo_total,
        r->cornea_normal.x, r->cornea_normal.y, r->cornea_normal.z,
        r->iris_diffuse.x, r->iris_diffuse.y, r->iris_diffuse.z,
        r->sclera_diffuse.x, r->sclera_diffuse.y, r->sclera_diffuse.z,
        r->specular.x, r->specular.y, r->specular.z,
    };
    unsigned char bytes[sizeof scalars/sizeof scalars[0]*8];
    for (size_t i = 0; i < sizeof scalars/sizeof scalars[0]; ++i) {
        uint64_t v = (uint64_t)(int64_t)llround(scalars[i]*1e6);
        for (unsigned j = 0; j < 8; ++j)
            bytes[8*i+j] = (unsigned char)(v >> (8*j));
    }
    return zcontract_digest_update(d, bytes, sizeof bytes) == ZCONTRACT_OK;
}

static bool golden(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    static const double coords[][2] = {{0,0}, {-0.57,0.13}, {0.43,0.11},
                                       {0.98,0.16}, {1.06,-0.14}, {1.25,0}};
    for (int preset = 0; preset < ZES_PRESET_COUNT; ++preset) {
        zes_material m;
        CHECK(zes_material_preset((zes_preset)preset, &m) == ZCONTRACT_OK);
        for (unsigned j = 0; j < sizeof coords/sizeof coords[0]; ++j) {
            for (unsigned angle = 0; angle < 4; ++angle) {
                zes_sample s = head_on();
                s.x = coords[j][0];
                s.y = coords[j][1];
                s.pupil_dilation = 0.31*angle;
                s.view_dir = tilt(26.0*angle);
                s.light_dir = tilt(18.0*angle);
                zes_result r;
                CHECK(zes_evaluate(&m, &s, &r) == ZCONTRACT_OK);
                CHECK(r.albedo_total >= 0 && r.albedo_total <= 1.0);
                CHECK(fabs(hypot(hypot(r.cornea_normal.x,r.cornea_normal.y),
                                 r.cornea_normal.z)-1.0) < 1e-12);
                CHECK(rgb_valid(r.radiance));
                CHECK(fingerprint(&digest, &r));
            }
        }
    }
    uint64_t result = zcontract_digest_finish(&digest);
    if (result != UINT64_C(0x0b0e2e0ec57ce9ea)) {
        fprintf(stderr, "unexpected eye digest %016" PRIx64 "\n", result);
        return false;
    }
    printf("%016" PRIx64 "\n", result);
    return true;
}

int main(void)
{
    zes_material m;
    if (zes_material_preset(ZES_BLUE, &m) != ZCONTRACT_OK)
        return 1;
    return !(parallax(&m) && curved_cap(&m) && caustic(&m) && pupil(&m) &&
             limbus(&m) && pupil_at_limbus(m) &&
             bad_material(m) && bad_directions(&m) && bad_sample(&m) && golden());
}
