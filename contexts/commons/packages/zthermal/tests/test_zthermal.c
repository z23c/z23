#include "zthermal/zthermal.h"

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

static void check(bool ok, int line, const char *expr)
{
    if (ok) return;
    fprintf(stderr, "line %d failed: %s\n", line, expr);
    exit(EXIT_FAILURE);
}

#define CHECK(expr) check((expr), __LINE__, #expr)

static void cooling(void)
{
    zthermal n = {};
    CHECK(zthermal_add_node(&n, 380, 100, 0, false) == 0);
    CHECK(zthermal_add_node(&n, 300, 0, 0, true) == 1);
    CHECK(zthermal_convection(&n, 0, 1, 20, 0.5));
    zthermal coarse = n;
    for (int i = 1; i <= 100; ++i) {
        CHECK(zthermal_step(&n, 0.5));
        CHECK(fabs(n.node[0].kelvin - (300 + 80 * exp(-i / 20.0))) < 2e-6);
        CHECK(n.node[1].kelvin == 300);
    }
    CHECK(zthermal_step(&coarse, 50));
    CHECK(fabs(coarse.node[0].kelvin - n.node[0].kelvin) < 0.0002);
}

static void isolated(void)
{
    zthermal n = {};
    CHECK(zthermal_add_node(&n, 400, 30, 0, false) == 0);
    CHECK(zthermal_add_node(&n, 280, 90, 0, false) == 1);
    CHECK(zthermal_conduction(&n, 0, 1, 2, 0.5, 0.25));
    CHECK(zthermal_radiation(&n, 1, 0, 0.8, 0.1));
    for (int i = 0; i < 100; ++i) {
        double energy;
        CHECK(zthermal_step(&n, 2));
        CHECK(zthermal_energy(&n, &energy));
        CHECK(fabs(energy - 37200) < 1e-8);
    }
    CHECK(fabs(n.node[0].kelvin - 310) < 1e-9);
    CHECK(fabs(n.node[1].kelvin - 310) < 1e-9);
}

static void divider(void)
{
    zthermal n = {};
    double w, j;
    CHECK(zthermal_add_node(&n, 360, 10, 0, true) == 0);
    CHECK(zthermal_add_node(&n, 300, 20, 0, false) == 1);
    CHECK(zthermal_add_node(&n, 300, 0, 0, true) == 2);
    CHECK(zthermal_conduction(&n, 0, 1, 4, 0.25, 0.5));
    CHECK(zthermal_convection(&n, 1, 2, 8, 0.5));
    CHECK(zthermal_residual(&n, &w) && w == 120);
    CHECK(zthermal_step(&n, 150));
    CHECK(fabs(n.node[1].kelvin - 320) < 1e-10);
    CHECK(zthermal_residual(&n, &w) && w < 1e-9);
    CHECK(zthermal_energy(&n, &j) && fabs(j - 6400) < 1e-8);
}

static void radiation(void)
{
    zthermal n = {};
    double source = 0.75 * 5.670374419e-8 * 0.2 * (25600000000.0 - 8100000000.0);
    CHECK(zthermal_add_node(&n, 0, 10, source, false) == 0);
    CHECK(zthermal_add_node(&n, 300, 0, 0, true) == 1);
    CHECK(zthermal_radiation(&n, 0, 1, 0.75, 0.2));
    zthermal copy = n;
    CHECK(zthermal_step(&n, 300));
    CHECK(zthermal_step(&copy, 300));
    CHECK(n.node[0].kelvin == copy.node[0].kelvin);
    CHECK(fabs(n.node[0].kelvin - 400) < 1e-9);
    double w;
    CHECK(zthermal_residual(&n, &w) && w < 1e-9);
}

static void invalid_nodes(void)
{
    zthermal n = {};
    CHECK(!zthermal_step(&n, 1));
    CHECK(zthermal_add_node(NULL, 0, 1, 0, false) == -1);
    CHECK(zthermal_add_node(&n, -1, 1, 0, false) == -1);
    CHECK(zthermal_add_node(&n, NAN, 1, 0, true) == -1);
    CHECK(zthermal_add_node(&n, 1, 0, 0, false) == -1);
    CHECK(zthermal_add_node(&n, 1, -1, 0, true) == -1);
    CHECK(zthermal_add_node(&n, 1, INFINITY, 0, false) == -1);
    CHECK(zthermal_add_node(&n, 1, 1, NAN, false) == -1);
    CHECK(n.nodes == 0);
}

static void invalid_links(void)
{
    zthermal n = {};
    CHECK(zthermal_add_node(&n, 1, 1, 0, false) == 0);
    CHECK(zthermal_add_node(&n, 2, 1, 0, false) == 1);
    CHECK(!zthermal_conduction(&n, 0, 1, -1, 1, 1));
    CHECK(!zthermal_conduction(&n, 0, 1, 1, 1, 0));
    CHECK(!zthermal_convection(&n, 0, 1, 1, INFINITY));
    CHECK(!zthermal_convection(&n, 0, 1, DBL_MAX, 2));
    CHECK(!zthermal_radiation(&n, 0, 1, NAN, 1));
    CHECK(!zthermal_radiation(&n, 0, 1, 1.01, 1));
    CHECK(!zthermal_radiation(&n, 0, 1, 0, 1));
    CHECK(!zthermal_convection(&n, 0, 0, 1, 1));
    CHECK(!zthermal_convection(&n, 0, 2, 1, 1));
    CHECK(n.links == 0);
}

static void rollback(void)
{
    zthermal n = {};
    double out = -1;
    CHECK(zthermal_add_node(&n, 1, 1, -2, false) == 0);
    CHECK(!zthermal_step(&n, -1));
    CHECK(!zthermal_step(&n, INFINITY));
    CHECK(!zthermal_step(&n, NAN));
    CHECK(zthermal_step(&n, 0));
    CHECK(!zthermal_step(&n, 1));
    CHECK(n.node[0].kelvin == 1);
    CHECK(zthermal_step(&n, 0.5));
    CHECK(n.node[0].kelvin == 0);
    n.node[0].kelvin = NAN;
    CHECK(!zthermal_energy(&n, &out));
    CHECK(!zthermal_residual(&n, &out));
    CHECK(out == -1);
}

static void capacity(void)
{
    zthermal n = {};
    for (int i = 0; i < 64; ++i)
        CHECK(zthermal_add_node(&n, 300, 1, 0, false) == i);
    CHECK(zthermal_add_node(&n, 300, 1, 0, false) == -1);
    for (size_t i = 0; i < 192; ++i)
        CHECK(zthermal_convection(&n, i % 64, (i + 1) % 64, 1, 1));
    CHECK(!zthermal_convection(&n, 0, 1, 1, 1));
    CHECK(zthermal_step(&n, 1));
    n.link[191].b = 64;
    CHECK(!zthermal_step(&n, 1));
}

int main(void)
{
    cooling();
    isolated();
    divider();
    radiation();
    invalid_nodes();
    invalid_links();
    rollback();
    capacity();
    puts("zthermal tests passed");
    return 0;
}
