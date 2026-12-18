/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztriplanar/ztriplanar.h"

#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

typedef struct zcontract_vec3d vec3;

static const vec3 flat = {0, 0, 1};
static const vec3 up = {0, 1, 0};
static const vec3 position = {3, -5, 7};
static const vec3 flat_samples[] = {{0, 0, 1}, {0, 0, 1}, {0, 0, 1}};

static double dot(vec3 a, vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static vec3 cross(vec3 a, vec3 b)
{
    return (vec3){a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x};
}

static void near_vec(vec3 a, vec3 b, double eps)
{
    vec3 d = {a.x - b.x, a.y - b.y, a.z - b.z};
    assert(dot(d, d) <= eps * eps);
}

static void digest_value(struct zcontract_digest *digest, double value)
{
    uint64_t word = (uint64_t)llround(value * 1000000.0);
    uint8_t le[8];
    for (unsigned i = 0; i < sizeof(le); ++i)
        le[i] = (uint8_t)(word >> (8 * i));
    assert(zcontract_digest_update(digest, le, sizeof(le)) == ZCONTRACT_OK);
}

static void digest_vec(struct zcontract_digest *digest, vec3 v)
{
    digest_value(digest, v.x);
    digest_value(digest, v.y);
    digest_value(digest, v.z);
}

static void check_flat(vec3 n, struct zcontract_digest *digest)
{
    double length = sqrt(dot(n, n));
    n = (vec3){n.x / length, n.y / length, n.z / length};
    const double sharpness[] = {1, 4, 16, 32};
    const double c[] = {n.x, n.y, n.z};
    for (unsigned s = 0; s < sizeof(sharpness) / sizeof(sharpness[0]); ++s) {
        ztp_weight_set w;
        assert(ztp_weights(&n, sharpness[s], &w));
        assert(fabs((w.axis[0] + w.axis[1] + w.axis[2]) - 1.0) <= 1e-12);
        for (unsigned axis = 0; axis < ZTP_AXES; ++axis) {
            assert(w.axis[axis] >= 0.0);
            if (c[axis] == 0.0)
                assert(w.axis[axis] == 0.0);
            if (fabs(c[axis]) == 1.0)
                assert(w.axis[axis] == 1.0);
            digest_value(digest, w.axis[axis]);
        }
        for (ztp_normal_mode mode = ZTP_WHITEOUT; mode <= ZTP_UDN; ++mode) {
            vec3 result;
            assert(ztp_blend_normals(&n, sharpness[s], 1, flat_samples, mode, &result));
            near_vec(result, n, 1e-6);
            digest_vec(digest, result);
        }
    }
}

static void check_weight_range(void)
{
    const vec3 huge = {DBL_MAX, DBL_MAX, DBL_MIN};
    const vec3 tiny = {0, -DBL_TRUE_MIN, 0};
    const vec3 skew = {1.0, 0x1p-20, 0x1p-40};
    ztp_weight_set w;
    assert(ztp_weights(&huge, 32, &w));
    assert(w.axis[0] == 0.5 && w.axis[1] == 0.5 && w.axis[2] == 0.0);
    assert(ztp_weights(&tiny, 32, &w));
    assert(w.axis[0] == 0.0 && w.axis[1] == 1.0 && w.axis[2] == 0.0);
    assert(ztp_weights(&skew, 32, &w));
    assert(w.axis[0] == 1.0 && w.axis[1] == 0x1p-640 && w.axis[2] == 0.0);
    vec3 result;
    assert(ztp_blend_normals(&tiny, 1, 1, flat_samples, ZTP_WHITEOUT, &result));
    near_vec(result, (vec3){0, -1, 0}, 0.0);
}

static void face_directions(struct zcontract_digest *digest)
{
    const vec3 faces[] = {{1,0,0}, {-1,0,0}, {0,1,0}, {0,-1,0}, {0,0,1}, {0,0,-1}};
    const vec3 tangents[] = {{0,0,-1}, {0,0,1}, {1,0,0}, {-1,0,0}, {1,0,0}, {-1,0,0}};
    const vec3 bitangents[] = {{0,1,0}, {0,1,0}, {0,0,-1}, {0,0,-1}, {0,1,0}, {0,1,0}};
    const vec3 samples[] = {{0.6,0,0.8}, {0.6,0,0.8}, {0.6,0,0.8}};
    for (unsigned i = 0; i < sizeof(faces) / sizeof(faces[0]); ++i) {
        ztp_projection p;
        assert(ztp_project_uv(&position, &faces[i], 2, &p));
        ztp_plane plane = p.axis[i / 2];
        assert(plane.uv.u == 2 * dot(position, tangents[i]));
        assert(plane.uv.v == 2 * dot(position, bitangents[i]));
        vec3 handedness = cross(plane.du_dp, plane.dv_dp);
        near_vec(handedness, (vec3){4*faces[i].x, 4*faces[i].y, 4*faces[i].z}, 0);
        for (ztp_normal_mode mode = ZTP_WHITEOUT; mode <= ZTP_UDN; ++mode) {
            vec3 result;
            assert(ztp_blend_normals(&faces[i], 4, 1, samples, mode, &result));
            assert(fabs(dot(result, result) - 1.0) <= 1e-12);
            assert(dot(result, tangents[i]) > 0.5);
            assert(dot(result, bitangents[i]) == 0.0);
            assert(dot(result, faces[i]) > 0.79);
            digest_vec(digest, result);
        }
    }
}

static void derivative_normal(void)
{
    const vec3 n = {0.6, 0, 0.8};
    const vec3 samples[] = {{0.6, 0, 0.8}, {0, 0, 1}, {0, 0, 1}};
    const vec3 tangent = {0.8, 0, -0.6};
    vec3 result;
    assert(ztp_blend_normals(&n, 1, 1, samples, ZTP_WHITEOUT, &result));
    /* The X plane's u = -z rises at 0.6 per metre along tangent. */
    double slope = (0.6 / 1.4) * (0.6 / 0.8) * 0.6;
    double unit_slope = dot(result, tangent) / dot(result, n);
    assert(fabs(unit_slope - slope) < 1e-12);
    assert(ztp_blend_normals(&n, 1, 2.0, samples, ZTP_WHITEOUT, &result));
    assert(fabs(dot(result, tangent) / dot(result, n) - 2.0 * unit_slope) < 1e-12);
    const vec3 grazing[] = {{1, 0, DBL_TRUE_MIN}, {0, 0, 1}, {0, 0, 1}};
    const vec3 side = {1, 0, 0};
    assert(ztp_blend_normals(&side, 32, 1, grazing, ZTP_WHITEOUT, &result));
    near_vec(result, (vec3){0, 0, -1}, 1e-12);
}

static ztp_layers presets(void)
{
    ztp_layers layers = {.use_bottom = true};
    assert(zmat_pbr_preset(ZMAT_PRESET_CONCRETE, &layers.axis[ZTP_X].pbr));
    assert(zmat_pbr_preset(ZMAT_PRESET_GRASS, &layers.axis[ZTP_Y].pbr));
    assert(zmat_pbr_preset(ZMAT_PRESET_WOOD, &layers.bottom.pbr));
    layers.axis[ZTP_X].tangent_normal = flat;
    layers.axis[ZTP_Y].tangent_normal = flat;
    layers.axis[ZTP_Z] = layers.axis[ZTP_X];
    layers.bottom.tangent_normal = flat;
    return layers;
}

static void material_transition(struct zcontract_digest *digest)
{
    ztp_layers layers = presets();
    float previous = 0.0f;
    for (unsigned step = 0; step <= 90; ++step) {
        double angle = step * (acos(-1.0) / 180.0);
        vec3 n = {cos(angle), sin(angle), 0};
        ztp_material result;
        assert(ztp_eval_material(&n, 4, 1, &layers, ZTP_WHITEOUT, &result));
        assert(zmat_pbr_validate(&result.pbr));
        near_vec(result.normal, n, 1e-6);
        float color = result.pbr.base_color[0];
        assert(color <= previous || step == 0);
        assert(previous - color < 0.02f);
        previous = color;
        if (step == 0)
            assert(color == layers.axis[ZTP_X].pbr.base_color[0]);
        if (step == 90)
            assert(color == layers.axis[ZTP_Y].pbr.base_color[0]);
        digest_value(digest, color);
        digest_value(digest, result.pbr.roughness);
    }
    vec3 ceiling = {0, -1, 0};
    ztp_material result;
    assert(ztp_eval_material(&ceiling, 4, 1, &layers, ZTP_RNM, &result));
    assert(result.pbr.base_color[0] == layers.bottom.pbr.base_color[0]);
    near_vec(result.normal, ceiling, 1e-6);

    layers.bottom.tangent_normal = (vec3){0.6, 0, 0.8};
    layers.bottom.pbr.normal_scale = 0;
    assert(ztp_eval_material(&ceiling, 4, 1, &layers, ZTP_WHITEOUT, &result));
    near_vec(result.normal, ceiling, 1e-6);
    layers.bottom.pbr.normal_scale = 2;
    assert(ztp_eval_material(&ceiling, 4, 2, &layers, ZTP_WHITEOUT, &result));
    assert(fabs(result.normal.x / result.normal.y - 3.0) < 1e-12);

    const vec3 near_side = {1, 1e-280, 0};
    layers.axis[ZTP_Y].tangent_normal = (vec3){0, 1, DBL_TRUE_MIN};
    layers.axis[ZTP_Y].pbr.normal_scale = FLT_TRUE_MIN;
    assert(ztp_eval_material(&near_side, 1, 1, &layers, ZTP_WHITEOUT, &result));
    double expected = ((double)FLT_TRUE_MIN / DBL_TRUE_MIN) * near_side.y;
    assert(fabs((-result.normal.z / result.normal.x) / expected - 1.0) < 1e-12);
}

static void cancelling_slopes(void)
{
    ztp_layers layers = presets();
    const vec3 n = {1, 1, 1};
    layers.axis[ZTP_X].tangent_normal = (vec3){1, 0, DBL_TRUE_MIN};
    layers.axis[ZTP_Y].tangent_normal = (vec3){0, -1, DBL_TRUE_MIN};
    layers.axis[ZTP_Z].tangent_normal = (vec3){0.6, 0, 0.8};
    layers.axis[ZTP_X].pbr.normal_scale = 0;
    layers.axis[ZTP_Y].pbr.normal_scale = 0;
    ztp_material expected, actual;
    assert(ztp_eval_material(&n, 1, 1, &layers, ZTP_WHITEOUT, &expected));
    layers.axis[ZTP_X].pbr.normal_scale = FLT_MAX;
    layers.axis[ZTP_Y].pbr.normal_scale = FLT_MAX;
    assert(ztp_eval_material(&n, 1, 1, &layers, ZTP_WHITEOUT, &actual));
    near_vec(actual.normal, expected.normal, 1e-12);
}

static double periodic_sample(const ztp_tap taps[ZTP_TAPS])
{
    double sum = 0.0, value = 0.0;
    for (unsigned i = 0; i < ZTP_TAPS; ++i) {
        assert(taps[i].weight >= 0.0);
        sum += taps[i].weight;
        value += taps[i].weight * sin(2 * acos(-1.0) * taps[i].uv.u);
    }
    assert(fabs(sum - 1.0) < 1e-12);
    return value;
}

static double stochastic_sample(double x, uint64_t seed, struct zcontract_digest *digest)
{
    ztp_stochastic out;
    const vec3 p = {x, 0, 1.25};
    assert(ztp_eval_stochastic(&p, &up, 1, seed, &out));
    assert(out.projection.axis[ZTP_Y].uv.u == x);
    if (digest) {
        for (unsigned i = 0; i < ZTP_AXES; ++i) {
            for (unsigned j = 0; j < ZTP_TAPS; ++j) {
                digest_value(digest, out.taps[i][j].uv.u);
                digest_value(digest, out.taps[i][j].uv.v);
                digest_value(digest, out.taps[i][j].weight);
            }
        }
    }
    return periodic_sample(out.taps[ZTP_Y]);
}

static void stochastic_transition(struct zcontract_digest *digest)
{
    double a = stochastic_sample(0.25, 17, digest);
    double b = stochastic_sample(64.25, 17, digest);
    assert(fabs(a - b) > 0.01);
    assert(a == stochastic_sample(0.25, 17, NULL));
    assert(a != stochastic_sample(0.25, 18, NULL));
    for (int edge = -4; edge <= 4; edge += 4) {
        const double eps = 1e-6;
        double left = stochastic_sample(edge - eps, 17, NULL);
        double center = stochastic_sample(edge, 17, digest);
        double right = stochastic_sample(edge + eps, 17, NULL);
        assert(fabs(left - right) < 2e-5);
        assert(fabs((right - center) - (center - left)) / eps < 1e-3);
    }
}

static void invalid_geometry(void)
{
    const struct {
        const vec3 *p, *n;
        double sharpness, tiling;
        bool valid_weights, valid_uv;
    } cases[] = {
        {NULL, &up, 4, 1, true, false},
        {&position, NULL, 4, 1, false, false},
        {&position, &(vec3){0,0,0}, 4, 1, false, false},
        {&position, &(vec3){NAN,1,0}, 4, 1, false, false},
        {&position, &(vec3){1,0,INFINITY}, 4, 1, false, false},
        {&(vec3){0,NAN,0}, &up, 4, 1, true, false},
        {&(vec3){0,0,INFINITY}, &up, 4, 1, true, false},
        {&(vec3){DBL_MAX,0,0}, &up, 4, 2, true, false},
        {&(vec3){nextafter(DBL_MAX / 2, DBL_MAX),0,0}, &up, 4, 2, true, false},
        {&position, &up, 4, 0, true, false},
        {&position, &up, 4, -1, true, false},
        {&position, &up, 4, NAN, true, false},
        {&position, &up, 4, INFINITY, true, false},
        {&position, &up, 0.99, 1, false, true},
        {&position, &up, 32.01, 1, false, true},
        {&position, &up, NAN, 1, false, true},
        {&position, &up, INFINITY, 1, false, true},
    };
    ztp_weight_set w;
    ztp_projection p;
    ztp_stochastic s;
    vec3 n;
    ztp_material m;
    const ztp_layers layers = presets();
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        double tiling = cases[i].tiling;
        if (!cases[i].valid_weights || !isfinite(tiling) || tiling <= 0.0) {
            memset(&n, 0xa5, sizeof(n));
            memset(&m, 0xa5, sizeof(m));
            assert(!ztp_blend_normals(cases[i].n, cases[i].sharpness, tiling, flat_samples, ZTP_UDN, &n));
            assert(!ztp_eval_material(cases[i].n, cases[i].sharpness, tiling, &layers, ZTP_RNM, &m));
            uint8_t sentinel[sizeof(m) + sizeof(n) + sizeof(w)];
            memset(sentinel, 0xa5, sizeof(sentinel));
            assert(memcmp(&n, sentinel, sizeof(n)) == 0);
            assert(memcmp(&m, sentinel, sizeof(m)) == 0);
            if (!cases[i].valid_weights) {
                memset(&w, 0xa5, sizeof(w));
                assert(!ztp_weights(cases[i].n, cases[i].sharpness, &w));
                assert(memcmp(&w, sentinel, sizeof(w)) == 0);
            }
        }
        if (!cases[i].valid_uv) {
            memset(&p, 0xa5, sizeof(p));
            memset(&s, 0xa5, sizeof(s));
            assert(!ztp_project_uv(cases[i].p, cases[i].n, cases[i].tiling, &p));
            assert(!ztp_eval_stochastic(cases[i].p, cases[i].n, cases[i].tiling, 0, &s));
            uint8_t sentinel[sizeof(p) + sizeof(s)];
            memset(sentinel, 0xa5, sizeof(sentinel));
            assert(memcmp(&p, sentinel, sizeof(p)) == 0);
            assert(memcmp(&s, sentinel, sizeof(s)) == 0);
        }
    }
    assert(!ztp_weights(&up, 1, NULL));
    assert(!ztp_project_uv(&position, &up, 1, NULL));
    assert(!ztp_eval_stochastic(&position, &up, 1, 0, NULL));
    assert(!ztp_blend_normals(&up, 1, 1, flat_samples, ZTP_UDN, NULL));
    assert(!ztp_eval_material(&up, 1, 1, &layers, ZTP_UDN, NULL));
}

static void invalid_samples(void)
{
    const vec3 invalid[] = {{0,0,0}, {0,0,-1}, {1,0,0}, {0,0,2},
                            {NAN,0,1}, {0,INFINITY,1}};
    vec3 out;
    ztp_material m;
    uint8_t sentinel[sizeof(m) + sizeof(out)];
    memset(sentinel, 0xa5, sizeof(sentinel));
    memcpy(&out, sentinel, sizeof(out));
    memcpy(&m, sentinel, sizeof(m));
    ztp_layers layers = presets();
    for (unsigned i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        vec3 samples[] = {flat, flat, invalid[i]};
        assert(!ztp_blend_normals(&up, 1, 1, samples, ZTP_WHITEOUT, &out));
        layers.axis[ZTP_Z].tangent_normal = invalid[i];
        assert(!ztp_eval_material(&up, 1, 1, &layers, ZTP_WHITEOUT, &m));
        assert(memcmp(&out, sentinel, sizeof(out)) == 0);
        assert(memcmp(&m, sentinel, sizeof(m)) == 0);
    }
    layers = presets();
    assert(!ztp_blend_normals(&up, 1, 1, NULL, ZTP_RNM, &out));
    assert(!ztp_blend_normals(&up, 1, 1, flat_samples, (ztp_normal_mode)99, &out));
    assert(!ztp_eval_material(&up, 1, 1, NULL, ZTP_RNM, &m));
    assert(!ztp_eval_material(&up, 1, 1, &layers, (ztp_normal_mode)99, &m));
    layers.bottom.pbr.roughness = NAN;
    assert(!ztp_eval_material(&up, 1, 1, &layers, ZTP_WHITEOUT, &m));
    assert(memcmp(&out, sentinel, sizeof(out)) == 0);
    assert(memcmp(&m, sentinel, sizeof(m)) == 0);
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    for (int x = -1; x <= 1; ++x)
        for (int y = -1; y <= 1; ++y)
            for (int z = -1; z <= 1; ++z)
                if (x || y || z) {
                    check_flat((vec3){x, y, z}, &digest);
                    check_flat((vec3){2*x, y, 3*z}, &digest);
                }
    check_weight_range();
    face_directions(&digest);
    derivative_normal();
    material_transition(&digest);
    cancelling_slopes();
    stochastic_transition(&digest);
    invalid_geometry();
    invalid_samples();
    uint64_t golden = zcontract_digest_finish(&digest);
    printf("%016" PRIx64 "\n", golden);
    assert(golden == UINT64_C(0xdc34de7268ce64fd));
    return 0;
}
