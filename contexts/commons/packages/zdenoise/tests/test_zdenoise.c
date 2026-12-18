/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdenoise/zdenoise.h"
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { W = 32, N = W * 24 };
static float depth[N], normal[3 * N], motion[2 * N], cur[3 * N], prev[3 * N], out[3 * N], var[N];
static uint16_t age[N], lengths[N];
static struct zdn_gbuffer g = {W, N / W, depth, normal, motion};
static struct zdn_temporal_cfg cfg = {0.05f, 1, 0.1f, 0.9f, 2, 8};
static uint64_t digest = UINT64_C(14695981039346656037);

static void hash(const void *data, size_t n)
{
    const unsigned char *p = data;
    for (size_t i = 0; i < n; ++i)
        digest = (digest ^ p[i]) * UINT64_C(1099511628211);
}
static bool accumulate(const struct zdn_gbuffer *old)
{
    return zdn_temporal_reproject(cur, prev, &g, old, age, &cfg, out, lengths, var);
}
static double variance(const float *v)
{
    double sum = 0, sq = 0;
    for (int i = 0; i < N; ++i) {
        double x = v[3 * i];
        sum += x;
        sq += x * x;
    }
    return sq / N - (sum / N) * (sum / N);
}
static void static_scene(void)
{
    uint32_t state = 43;
    double baseline = 0;
    for (int frame = 1; frame <= 8; ++frame) {
        for (int i = 0; i < N; ++i) {
            state = state * 1664525u + 1013904223u;
            float noise = (float)(state >> 16) / 65536 - 0.5f;
            for (int c = 0; c < 3; ++c)
                cur[3 * i + c] = 0.5f + 0.25f * noise;
        }
        baseline += variance(cur) / 8;
        assert(accumulate(&g));
        for (int i = 0; i < N; ++i) {
            assert(lengths[i] == frame);
            assert(isfinite(var[i]) && var[i] >= 0);
        }
        memcpy(prev, out, sizeof prev);
        memcpy(age, lengths, sizeof age);
    }
    printf("variance reduction %.3fx\n", baseline / variance(out));
    assert(variance(out) * 4 < baseline);
    hash(out, sizeof out);
    hash(var, sizeof var);
    hash(lengths, sizeof lengths);
}
static void motion_edges(void)
{
    float d[N], v[3 * N];
    memcpy(d, depth, sizeof d);
    memcpy(v, normal, sizeof v);
    struct zdn_gbuffer old = {W, N / W, d, v, NULL};
    int i = W + 1;
    for (int j = 0; j < N; ++j) {
        age[j] = 1;
        cur[3 * j] = j % W == 1 ? 0 : 1;
        prev[3 * j] = 0;
    }
    motion[2 * i] = motion[2 * i + 1] = 0.5f;
    prev[3 * (i + W + 1)] = 1;
    assert(accumulate(&old) && out[3 * i] == 0.125f);
    d[i + W + 1] = 3;
    assert(accumulate(&old) && out[3 * i] == 0 && lengths[i] == 2);
    motion[2 * i] = motion[2 * i + 1] = 0;
    prev[3 * i] = 10;
    assert(accumulate(&old) && out[3 * i] == 0.5f);
    cfg.variance_gamma = 0;
    assert(accumulate(&old) && fabs(out[3 * i] - 1.0 / 3) < 1e-6);
    cfg.variance_gamma = 2;
    d[i] = 3;
    assert(accumulate(&old) && lengths[i] == 1 && out[3 * i] == 0);
    d[i] = 1;
    v[3 * i + 2] = -1;
    assert(accumulate(&old) && lengths[i] == 1 && out[3 * i] == 0);
    motion[2 * i] = FLT_MAX;
    assert(accumulate(&g) && lengths[i] == 1 && out[3 * i] == 0);
    motion[2 * i] = 0;
    age[i] = UINT16_MAX;
    assert(accumulate(&g) && lengths[i] == 8);
}
static void spatial(void)
{
    struct zdn_atrous_cfg a = {1, 10, 0.1f, 0.01f};
    for (int i = 0; i < N; ++i) {
        bool right = i % W >= W / 2;
        depth[i] = right ? 5 : 1;
        var[i] = 0.01f;
        cur[3 * i] = (right ? 0.8f : 0.2f) + (i % 2 ? 0.1f : -0.1f);
        cur[3 * i + 1] = cur[3 * i + 2] = right;
    }
    assert(zdn_atrous_filter(cur, var, &g, &a, out));
    double error = 0;
    for (int i = 0; i < N; ++i) {
        double target = i % W >= W / 2 ? 0.8 : 0.2;
        error += fabs(out[3 * i] - target);
        assert(fabs(out[3 * i + 1] - cur[3 * i + 1]) < 1e-6);
    }
    assert(error / N < 0.02);
    hash(out, sizeof out);
    a.step_size = 16;
    a.sigma_depth = a.sigma_normal = a.sigma_color = FLT_TRUE_MIN;
    cur[0] = FLT_MAX;
    cur[3 * 16] = -FLT_MAX;
    assert(zdn_atrous_filter(cur, var, &g, &a, out) && out[0] == FLT_MAX);
    assert(accumulate(&g) && isfinite(var[0]));
    a.step_size = 3;
    assert(!zdn_atrous_filter(cur, var, &g, &a, out) && out[0] == 0);
    a.step_size = 1;
    var[0] = -1;
    assert(!zdn_atrous_filter(cur, var, &g, &a, out));
    var[0] = 0;
    assert(!zdn_atrous_filter(cur, var, &g, &a, cur));
}
static void upscale(void)
{
    float low[12];
    for (int i = 0; i < 12; ++i)
        low[i] = 0.37f;
    assert(zdn_upscale_bilinear_rcas(low, 2, 2, 4, 4, 1, prev, 48, out));
    for (int i = 0; i < 48; ++i)
        assert(out[i] == 0.37f);
    for (int i = 0; i < 12; ++i)
        low[i] = i < 3 ? 0.8f : 0.2f;
    assert(zdn_upscale_bilinear_rcas(low, 2, 2, 4, 4, 0, prev, 48, out));
    assert(memcmp(prev, out, 48 * sizeof(float)) == 0 && fabs(out[3] - 0.65) < 1e-6);
    assert(zdn_upscale_bilinear_rcas(low, 2, 2, 4, 4, 1, prev, 48, out));
    assert(out[3] > prev[3]);
    for (int i = 0; i < 48; ++i) {
        int x = i / 3 % 4, y = i / 12;
        int taps[] = {i, x ? i - 3 : i, x < 3 ? i + 3 : i, y ? i - 12 : i, y < 3 ? i + 12 : i};
        float lo = prev[i], hi = prev[i];
        for (int j = 1; j < 5; ++j) {
            lo = fminf(lo, prev[taps[j]]);
            hi = fmaxf(hi, prev[taps[j]]);
        }
        assert(out[i] >= lo && out[i] <= hi);
    }
    hash(out, 48 * sizeof(float));
    assert(!zdn_upscale_bilinear_rcas(low, 2, 2, 4, 4, 1, prev, 47, out) && out[47] == 0);
    assert(!zdn_upscale_bilinear_rcas(low, 2, 2, 4, 4, 1, out + 1, 48, out));
    assert(!zdn_upscale_bilinear_rcas(low, 2, 2, 1, 4, 1, prev, 48, out));
    assert(!zdn_upscale_bilinear_rcas(low, 2, 2, 4, 4, NAN, prev, 48, out));
    low[0] = INFINITY;
    assert(!zdn_upscale_bilinear_rcas(low, 2, 2, 4, 4, 1, prev, 48, out));
    assert(!zdn_upscale_bilinear_rcas(low, 2, 2, UINT32_MAX, UINT32_MAX, 1, prev, 48, out));
}
static void invalid(void)
{
    motion[0] = NAN;
    out[0] = var[0] = 1;
    lengths[0] = 2;
    assert(!accumulate(&g) && !out[0] && !lengths[0] && !var[0]);
    motion[0] = 0;
    assert(!zdn_temporal_reproject(cur, prev, &g, &g, age, &cfg, out, lengths, out + 1));
    assert(!zdn_temporal_reproject(cur, prev, &g, &g, age, &cfg, out, age, var));
    cfg.alpha_min = NAN;
    assert(!accumulate(&g));
    cfg.alpha_min = 0;
    normal[2] = 0;
    assert(!accumulate(&g));
    normal[2] = 1;
    prev[1] = INFINITY;
    assert(!accumulate(&g));
    assert(!accumulate(NULL));
}
static struct zdn_svgf_state states[2][N];
static uint32_t mesh[N];
static float work[5*N], clean[3*N];
static const struct zdn_svgf_cfg filter = {4, 32, 1};

static void noise(void)
{
    uint32_t seed = 71;
    for (int i = 0; i < N; ++i) {
        mesh[i] = i%W >= W/2;
        depth[i] = 1 + mesh[i];
        normal[3*i] = normal[3*i+1] = motion[2*i] = motion[2*i+1] = 0;
        normal[3*i+2] = 1;
        seed = seed*1664525u + 1013904223u;
        float error = .36f*((seed >> 8)/16777216.f - .5f);
        for (int c = 0; c < 3; ++c) {
            clean[3*i+c] = mesh[i] ? .8f : .2f;
            cur[3*i+c] = clean[3*i+c] + error;
        }
    }
    assert(zdn_svgf_denoise(cur,&g,mesh,&filter,NULL,states[0],work,5*N,out));
    double gain = zdn_metric_psnr(clean,out,W,N/W) - zdn_metric_psnr(clean,cur,W,N/W);
    double edge = 0;
    for (int i = W/2; i < N; i += W)
        edge += out[3*i] - out[3*i-3];
    edge /= N/W;
    printf("SVGF gain %.3f dB, edge %.4f\n",gain,edge);
    assert(gain >= 8 && edge >= .7*.6);
    assert(zdn_svgf_denoise(cur,&g,mesh,&filter,NULL,states[1],work,5*N,prev));
    assert(!memcmp(out,prev,sizeof out));
    mesh[0]++;
    depth[1] += 1;
    normal[8] = -1;
    motion[6] = 1;
    assert(zdn_svgf_denoise(cur,&g,mesh,&filter,states[0],states[1],work,5*N,out));
    for (int i = 0; i < 3; ++i)
        assert(states[1][i].history_len == 1);
    assert(states[1][3].history_len == 2);
    assert(fabs(states[1][3].mean - .5*(states[0][3].mean+states[0][4].mean)) < 1e-10);
    assert(fabs(states[1][3].second_moment -
                .5*(states[0][3].second_moment+states[0][4].second_moment)) < 1e-10);
    for (int t = 2; t <= 4; ++t)
        assert(zdn_svgf_denoise(cur,&g,mesh,&filter,states[1-t%2],states[t%2],work,5*N,out));
    assert(states[0][5].history_len == 5);
    for (int i = 0; i < 3*N; ++i)
        cur[i] = FLT_MAX;
    for (int t = 0; t < 4; ++t)
        assert(zdn_svgf_denoise(cur,&g,mesh,&filter,t ? states[1-t%2] : NULL,
                                states[t%2],work,5*N,out));
    assert(out[0] == FLT_MAX);
    assert(!zdn_svgf_denoise(cur,&g,mesh,&filter,NULL,states[1],work,5*N-1,out));
}

static struct zdn_taa_pixel frames[2][N];

static void moving(void)
{
    struct zdn_jitter zero = {0};
    memset(motion,0,sizeof motion);
    for (int t = 0; t < 8; ++t) {
        for (int i = 0; i < N; ++i) {
            bool bright = i%W >= 3*t && i%W < 3*t+3;
            depth[i] = bright ? 1 : 2;
            motion[2*i] = bright ? -3 : 0;
            for (int c = 0; c < 3; ++c)
                cur[3*i+c] = bright;
        }
        assert(zdn_taa_upscale(cur,&g,zero,W,N/W,t ? frames[1-t%2] : NULL,frames[t%2]));
        for (int i = 0; i < N; ++i)
            assert(!memcmp(frames[t%2][i].rgb,cur+3*i,3*sizeof(float)));
    }
    /* A fractional footprint straddles two surfaces with different depths. */
    motion[40] = .4f;
    assert(zdn_taa_upscale(cur,&g,zero,W,N/W,frames[1],frames[0]));
    assert(frames[0][20].rgb[0] == 0 && frames[0][20].weight > 1);
    /* Stale bright history on unchanged geometry must clip to black. */
    memset(cur,0,sizeof cur);
    memset(motion,0,sizeof motion);
    normal[2] = -1;
    assert(zdn_taa_upscale(cur,&g,zero,W,N/W,frames[1],frames[0]));
    assert(frames[0][0].weight == 1);
    for (int i = 0; i < N; ++i)
        assert(!memcmp(frames[0][i].rgb,cur+3*i,3*sizeof(float)));
}

static void moving_light(void)
{
    struct zdn_jitter zero = {0};
    memset(cur,0,sizeof cur);
    memset(motion,0,sizeof motion);
    for (int t = 0; t < 8; ++t) {
        for (int c = 0; c < 3; ++c) {
            cur[3*t+c] = 0;
            cur[3*(t+1)+c] = 1;
        }
        assert(zdn_taa_upscale(cur,&g,zero,W,N/W,t ? frames[1-t%2] : NULL,frames[t%2]));
        for (int i = 0; i < N; ++i)
            assert(!memcmp(frames[t%2][i].rgb,cur+3*i,3*sizeof(float)));
    }
}

static float signal_at(double x, double y)
{
    return (float)(.5 + .25*cos(.64*x) + .2*cos(.53*y));
}

static void resolution(void)
{
    struct zdn_gbuffer low = {W/2,N/W/2,depth,normal,motion};
    for (int i = 0; i < N; ++i) {
        depth[i] = normal[3*i+2] = 1;
        for (int c = 0; c < 3; ++c)
            clean[3*i+c] = signal_at(i%W+.5,i/W+.5);
    }
    assert(zdn_halton_jitter(0).x == 0 && zdn_halton_jitter(1).x == -.25f);
    for (int t = 0; t < 4; ++t) {
        struct zdn_jitter j = zdn_halton_jitter(t);
        for (int i = 0; i < N/4; ++i)
            for (int c = 0; c < 3; ++c)
                cur[3*i+c] = signal_at(2*(i%(W/2)+.5+j.x),2*(i/(W/2)+.5+j.y));
        assert(zdn_taa_upscale(cur,&low,j,W,N/W,t ? frames[1-t%2] : NULL,frames[t%2]));
        static struct zdn_taa_pixel repeat[N];
        assert(zdn_taa_upscale(cur,&low,j,W,N/W,t ? frames[1-t%2] : NULL,repeat));
        assert(!memcmp(repeat,frames[t%2],sizeof repeat));
    }
    for (int i = 0; i < N; ++i)
        memcpy(out+3*i,frames[1][i].rgb,3*sizeof(float));
    for (int i = 0; i < N/4; ++i)
        for (int c = 0; c < 3; ++c)
            cur[3*i+c] = signal_at(2*(i%(W/2))+1,2*(i/(W/2))+1);
    assert(zdn_upscale_bilinear_rcas(cur,W/2,N/W/2,W,N/W,0,work,5*N,prev));
    double gain = zdn_metric_psnr(out,clean,W,N/W) - zdn_metric_psnr(prev,clean,W,N/W);
    printf("TAA 2x gain %.3f dB\n",gain);
    assert(gain >= 2);
}

static void metrics(void)
{
    assert(zdn_metric_ssim(clean,clean,W,N/W) == 1);
    assert(zdn_metric_psnr(clean,clean,W,N/W) == INFINITY);
    double psnr = INFINITY, ssim = 1;
    for (int t = 1; t <= 3; ++t) {
        for (int i = 0; i < 3*N; ++i)
            out[i] = clean[i] + .1f*t;
        double p = zdn_metric_psnr(clean,out,W,N/W), s = zdn_metric_ssim(clean,out,W,N/W);
        assert(isfinite(p) && isfinite(s) && p < psnr && s < ssim);
        assert(fabs(p + 20*log10(.1*t)) < 1e-5);
        assert(fabs(zdn_metric_rmse(clean,out,W,N/W)-.1*t) < 1e-6);
        assert(s == zdn_metric_ssim(clean,out,W,N/W));
        psnr = p;
        ssim = s;
    }
}
int main(void)
{
    for (int i = 0; i < N; ++i) {
        depth[i] = 1;
        normal[3 * i + 2] = 1;
    }
    static_scene();
    motion_edges();
    spatial();
    upscale();
    invalid();
    noise();
    moving();
    moving_light();
    resolution();
    metrics();
    printf("FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
