/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zrestirgpu/zrestirgpu.h"
#include "../app/cedar.h"
#include <assert.h>
#include <stdio.h>
typedef zrestir_light L;
typedef zrestir_reservoir R;
typedef zrestir_source S;
static void weighted(void)
{
    L l[] = {{1, 1, 1, 1}, {3, 3, 3, 1}, {0, 0, 0, 0}};
    R r = {0};
    assert(zrestir_draw(&r, 0, l, 3, .2, 0));
    assert(zrestir_draw(&r, 1, l, 3, .6, .49));
    assert(r.id == 1 && r.count == 2);
    assert(zrestir_draw(&r, 2, l, 3, .2, 0));
    assert(fabs(zrestir_resolve(r, l, 3).r - 10. / 3) < 1e-9);
    assert(!zrestir_draw(&r, 1, l, 3, 0, .1));
    assert(!zrestir_draw(&r, 1, l, 3, .5, 1));
    assert(!zrestir_draw(&r, 3, l, 3, .5, .2));
    R extreme = {0};
    L bright = {4, 0, 0, 1};
    assert(!zrestir_draw(&extreme, 0, &bright, 1, 1e-308, 0));
    assert(!extreme.count);
}

static void disocclusion(void)
{
    L current[] = {{2, 0, 0, 1}, {0, 4, 0, 0}, {0, 0, 3, .5f}};
    L previous[] = {{2, 0, 0, 0}, {0, 4, 0, 1}, {0, 0, 9, 1}};
    L spatial[] = {{1, 0, 0, 1}, {0, 4, 0, 1}, {0, 0, 3, 0}};
    S src[] = {{{0}, current}, {{0}, previous}, {{0}, spatial}};
    uint32_t seed = 123;
    double red = 0, blue = 0;
    enum { N = 100000 };
    for (int i = 0; i < N; i++) {
        for (int j = 0; j < 3; j++)
            assert(zrestir_generate(&src[j].reservoir, src[j].lights, 3, 2 + j, &seed));
        R r;
        assert(zrestir_reuse(&r, src, 3, 3, &seed));
        zrestir_rgb rgb = zrestir_resolve(r, current, 3);
        assert(rgb.g == 0);
        red += rgb.r;
        blue += rgb.b;
    }
    printf("disocclusion RGB %.5f 0 %.5f vs 2 0 1.5\n", red / N, blue / N);
    assert(fabs(red / N - 2) < .03 && fabs(blue / N - 1.5) < .04);
}

static void variance(void)
{
    L tables[4][LIGHTS];
    L *l = tables[0];
    cedar(l, 64, 48);
    cedar(tables[1], 64, 47);
    cedar(tables[2], 63, 48);
    cedar(tables[3], 65, 48);
    double exact = 0;
    for (int i = 0; i < LIGHTS; i++)
        exact += l[i].r * l[i].visibility;
    uint32_t seed = 142;
    double naive = 0, reuse = 0, mean = 0, baseline = 0;
    enum { N = 50000 };
    for (int i = 0; i < N; i++) {
        S s[4];
        for (int j = 0; j < 4; j++) {
            s[j].lights = tables[j];
            assert(zrestir_generate(&s[j].reservoir, tables[j], LIGHTS, 1, &seed));
        }
        R r;
        assert(zrestir_reuse(&r, s, 4, LIGHTS, &seed));
        double a = zrestir_resolve(s[0].reservoir, l, LIGHTS).r - exact;
        double b = zrestir_resolve(r, l, LIGHTS).r - exact;
        naive += a * a;
        baseline += a;
        reuse += b * b;
        mean += b;
    }
    double va = (naive - baseline * baseline / N) / (N - 1);
    double vb = (reuse - mean * mean / N) / (N - 1);
    assert(vb < .32 * va);
    printf("Cedar Street mean %.5f vs %.5f, variance one draw %.5f vs spatiotemporal %.5f\n",
           exact + mean / N, exact, va, vb);
    assert(fabs(mean / N) < .02 * exact && reuse < .32 * naive);
}

int main(void)
{
    weighted();
    disocclusion();
    variance();
}
