// SPDX-License-Identifier: Apache-2.0
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <zspice/zspice.h>

static void check(bool ok, int line)
{
    if (!ok) {
        fprintf(stderr, "check failed at line %d\n", line);
        exit(EXIT_FAILURE);
    }
}
#define CHECK(expr) check((expr), __LINE__)
#define ADD(c,k,a,b,v) CHECK(zsp_add(&(c), k, a, b, v) == ZSP_OK)

static void divider(void)
{
    zsp_circuit c = {};
    ADD(c,'V',1,0,12);
    ADD(c,'R',1,2,1000);
    ADD(c,'R',2,0,2000);
    CHECK(zsp_solve_dc(&c) == ZSP_OK);
    CHECK(fabs(c.voltage[2]-8) < 1e-9);
    CHECK(fabs(c.source_current[0]+0.004) < 1e-12);
    ADD(c,'R',1,32,300);
    ADD(c,'R',32,0,600);
    ADD(c,'R',2,32,100);
    CHECK(zsp_solve_dc(&c) == ZSP_OK);
    CHECK(fabs(c.voltage[32]-8) < 1e-9);
    CHECK(fabs(c.current[5]) < 1e-12);
    CHECK(c.kcl_max < 1e-12);
}

static void charging(zsp_method method)
{
    zsp_circuit c = {.method=method};
    ADD(c,'V',1,0,5);
    ADD(c,'R',1,2,1000);
    ADD(c,'C',2,0,1e-6);
    zsp_circuit repeat = c;
    for (unsigned i = 1; i <= 5000; ++i) {
        CHECK(zsp_step_transient(&c, 1e-6) == ZSP_OK);
        CHECK(zsp_step_transient(&repeat, 1e-6) == ZSP_OK);
        CHECK(c.voltage[2] == repeat.voltage[2]);
        CHECK(c.current[2] == repeat.current[2]);
        CHECK(fabs(c.voltage[2]-5*(1-exp(-0.001*i))) < 0.00251);
        CHECK(c.kcl_max < 1e-10);
    }
    CHECK(zsp_solve_dc(&c) == ZSP_OK);
    CHECK(c.time == 0 && c.current[2] == 0 && fabs(c.voltage[2]-5) < 1e-10);
}

static void inductive(zsp_method method)
{
    zsp_circuit c = {.method=method};
    ADD(c,'V',1,0,1);
    ADD(c,'R',1,2,10);
    ADD(c,'L',2,0,0.01);
    for (int i = 1; i <= 3000; ++i) {
        CHECK(zsp_step_transient(&c, 1e-6) == ZSP_OK);
        CHECK(fabs(c.current[2]-0.1*(1-exp(-0.001*i))) < 5.1e-5);
    }
    CHECK(zsp_solve_dc(&c) == ZSP_OK);
    CHECK(fabs(c.current[2]-0.1) < 1e-12 && c.voltage[2] == 0);
}

static void ringing(zsp_method method)
{
    zsp_circuit c = {.method=method};
    ADD(c,'V',1,0,1);
    ADD(c,'R',1,2,2);
    ADD(c,'L',2,3,0.01);
    ADD(c,'C',3,0,0.0001);
    double omega = sqrt(1e6-1e4);
    for (int i = 1; i <= 10000; ++i) {
        CHECK(zsp_step_transient(&c, 1e-6) == ZSP_OK);
        double t = i*1e-6;
        double v = 1-exp(-100*t)*(cos(omega*t)+100/omega*sin(omega*t));
        CHECK(fabs(c.voltage[3]-v) < (method == ZSP_BE ? 0.002 : 0.00051));
        if (i == 3157) CHECK(c.voltage[3] > 1.7);
        if (i == 6315) CHECK(c.voltage[3] < 0.5);
        if (i == 9472) CHECK(c.voltage[3] > 1.3 && c.voltage[3] < 1.4);
    }
}

static void rectifier(double saturation)
{
    zsp_circuit c = {};
    CHECK(zsp_add_pulse(&c,1,0,-12,12,1,1,2) == ZSP_OK);
    ADD(c,'R',1,2,1000);
    ADD(c,'D',2,0,saturation);
    CHECK(zsp_solve_dc(&c) == ZSP_OK);
    CHECK(fabs(c.current[2]+saturation) < 1e-14);
    for (int i = 1; i <= 10; ++i) {
        CHECK(zsp_step_transient(&c,1) == ZSP_OK);
        CHECK(c.kcl_max < 1e-6);
        CHECK(fabs(c.current[1]-c.current[2]) < 1e-10);
        if (i%2) {
            CHECK(c.current[2] > 0.011);
            if (saturation) {
                CHECK(c.voltage[2] > 0.5 && c.voltage[2] < 0.7);
                CHECK(fabs(c.current[2]-saturation*expm1(c.voltage[2]/0.02585)) < 1e-12);
            } else CHECK(fabs(c.voltage[2]) < 1e-12);
        } else CHECK(fabs(c.voltage[2]+12) < 1e-8);
    }
}

static void selecting(double lower)
{
    zsp_circuit c = {};
    ADD(c,'V',1,0,lower);
    ADD(c,'V',2,0,10);
    ADD(c,'D',1,3,0);
    ADD(c,'D',2,3,0);
    ADD(c,'R',3,0,1000);
    CHECK(zsp_solve_dc(&c) == ZSP_OK);
    CHECK(c.voltage[3] == 10 && c.current[2] == 0);
    CHECK(fabs(c.current[3] - 0.01) < 1e-12);
    c = (zsp_circuit){};
    ADD(c,'I',0,1,0.002);
    ADD(c,'D',1,0,0);
    CHECK(zsp_solve_dc(&c) == ZSP_OK);
    CHECK(c.voltage[1] == 0 && c.current[1] == 0.002);
}

static void history(void)
{
    zsp_circuit c = {.method=ZSP_TRAP};
    CHECK(zsp_add_pulse(&c,1,0,2,4,1,2,4) == ZSP_OK);
    ADD(c,'R',1,2,1);
    ADD(c,'C',2,0,1);
    CHECK(zsp_solve_dc(&c) == ZSP_OK);
    CHECK(c.voltage[2] == 2);
    CHECK(zsp_step_transient(&c,1) == ZSP_OK);
    CHECK(fabs(c.voltage[2]-8.0/3) < 1e-12);
    c = (zsp_circuit){};
    ADD(c,'D',1,0,1e-12);
    ADD(c,'I',1,0,1e-9);
    CHECK(zsp_step_transient(&c,1) == ZSP_ERR_CONVERGENCE);
    CHECK(c.time == 0 && c.voltage[1] == 0);
}

static void invalid(void)
{
    zsp_circuit c = {};
    CHECK(zsp_add(&c,'R',1,0,NAN) == ZSP_ERR_INVALID);
    CHECK(zsp_add(&c,'V',1,0,INFINITY) == ZSP_ERR_INVALID);
    CHECK(zsp_add(&c,'L',1,0,0) == ZSP_ERR_INVALID);
    CHECK(zsp_add(&c,'C',33,0,1) == ZSP_ERR_INVALID);
    CHECK(zsp_add_pulse(&c,1,0,0,1,0,2,1) == ZSP_ERR_INVALID);
    CHECK(!c.count);
    ADD(c,'I',0,1,0.01);
    ADD(c,'C',1,0,1);
    CHECK(zsp_step_transient(&c,1) == ZSP_OK);
    CHECK(zsp_step_transient(&c,NAN) == ZSP_ERR_INVALID);
    CHECK(zsp_step_transient(&c,0) == ZSP_ERR_INVALID);
    CHECK(zsp_solve_dc(&c) == ZSP_ERR_SINGULAR);
    CHECK(c.voltage[1] == 0.01 && c.time == 1 && c.current[1] == 0.01);
}

static void limits(void)
{
    zsp_circuit c = {};
    ADD(c,'V',1,2,1);
    ADD(c,'R',1,2,3);
    CHECK(zsp_solve_dc(&c) == ZSP_ERR_SINGULAR);
    ADD(c,'V',1,0,1);
    ADD(c,'V',1,0,2);
    CHECK(zsp_solve_dc(&c) == ZSP_ERR_SINGULAR);
    c = (zsp_circuit){};
    for (int i = 1; i <= 8; ++i) ADD(c,'V',i,0,i);
    CHECK(zsp_add(&c,'V',9,0,1) == ZSP_ERR_CAPACITY);
    for (int i = 0; i < 56; ++i) ADD(c,'L',8,0,1);
    CHECK(zsp_add(&c,'R',1,0,1) == ZSP_ERR_CAPACITY);
    CHECK(zsp_step_transient(&c,1) == ZSP_OK);
    CHECK(c.source_current[7] == -448);
}

int main(void)
{
    divider();
    charging(ZSP_BE);
    charging(ZSP_TRAP);
    inductive(ZSP_BE);
    inductive(ZSP_TRAP);
    ringing(ZSP_BE);
    ringing(ZSP_TRAP);
    rectifier(0);
    rectifier(1e-12);
    selecting(5);
    selecting(10 - 1e-9);
    history();
    invalid();
    limits();
    puts("All circuit checks passed.");
    return EXIT_SUCCESS;
}
