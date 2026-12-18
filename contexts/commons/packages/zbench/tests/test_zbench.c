/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include <zbench/zbench.h>

#include <assert.h>
#include <math.h>
#include <string.h>

typedef struct {
    size_t calls, ticks;
    uint64_t times[8];
} fixture;

static void step(void *context)
{
    fixture *f = context;
    ++f->calls;
}

static bool tick(void *context, uint64_t *ns)
{
    fixture *f = context;
    if (f->ticks == 8)
        return false;
    *ns = f->times[f->ticks++];
    return true;
}

static void test_runner(void)
{
    fixture f = {.times = {1, 101, 110, 117, 120, 121, 130, 134}};
    zbench_config config = {step, &f, tick, &f, 2, 4, 2};
    uint64_t ring[3];
    zbench_summary s;
    assert(zbench_run(&config, ring, 3, &s));
    assert(f.calls == 12 && f.ticks == 8);
    assert(s.count == 3 && ring[0] == 1 && ring[1] == 4 && ring[2] == 7);
    assert(s.min == 0.5L && s.p50 == 2 && s.max == 3.5L);
    assert(s.ops_sec == 500000000 && s.ops_sec_floor == 500000000);
    assert(!zbench_run(&config, ring, 3, &s));
    f.ticks = 0;
    f.times[0] = 102;
    assert(!zbench_run(&config, ring, 3, &s));
    assert(f.ticks == 2);
    assert(!zbench_run(&config, ring, 0, &s));
    config.operations = 0;
    assert(!zbench_run(&config, ring, 3, &s));
}

static void test_distribution(void)
{
    uint64_t a[100];
    for (size_t i = 0; i < 100; ++i)
        a[i] = 100 - i;
    zbench_summary s;
    assert(zbench_summarize(a, 100, 1, &s));
    assert(s.min == 1 && s.max == 100 && s.p50 == 50.5L);
    assert(s.p95 == 95 && s.p99 == 99 && s.trimmed_mean == 50.5L);
    assert(fabsl(s.stddev - sqrtl(833.25L)) < 1e-12L);
    assert(s.ops_sec_floor == 19801980);
    for (size_t i = 0; i < 100; ++i)
        assert(a[i] == i + 1);
    a[99] = UINT64_MAX;
    assert(zbench_summarize(a, 100, 1, &s));
    assert(s.trimmed_mean == 50.5L);
}

static void test_limits(void)
{
    zbench_summary s;
    uint64_t a[] = {UINT64_MAX, UINT64_MAX - 1, UINT64_MAX - 2};
    assert(zbench_summarize(a, 3, 1, &s));
    assert(s.trimmed_mean == (long double)(UINT64_MAX - 1));
    assert(fabsl(s.stddev - sqrtl(2.0L / 3)) < 1e-12L);
    assert(s.ops_sec_floor == 0);
    a[0] = 0;
    a[1] = 1;
    assert(zbench_summarize(a, 2, UINT32_MAX, &s));
    assert(s.ops_sec_floor == 2000000000ULL * UINT32_MAX);
    assert(zbench_summarize(a, 1, 1, &s));
    assert(s.stddev == 0 && s.ops_sec == 0 && s.ops_sec_floor == 0);
    assert(!zbench_summarize(a, 0, 1, &s));
    assert(!zbench_summarize(a, 1, 0, &s));
    assert(!zbench_summarize(NULL, 1, 1, &s));
}

static void test_compare(void)
{
    zbench_comparison c;
    assert(zbench_compare(100, 105, 500, &c));
    assert(c.change_bp == 500 && !c.regression);
    assert(zbench_compare(100, 105.001L, 500, &c));
    assert(c.change_bp == 500 && c.regression);
    assert(zbench_compare(100, 80, 0, &c));
    assert(c.change_bp == -2000 && !c.regression);
    assert(!zbench_compare(0, 1, 0, &c));
    assert(!zbench_compare(1, NAN, 0, &c));
    long double boundary = 1 + (0x1p63L - 0.5L) / 10000;
    assert(!zbench_compare(1, boundary, 0, &c));
    assert(!zbench_compare(1, UINT64_MAX, 0, &c));
}

static void test_json(void)
{
    uint64_t a[] = {3, 5};
    zbench_summary s;
    zbench_comparison c = {-125, false};
    assert(zbench_summarize(a, 2, 2, &s));
    const char expected[] =
        "{\"count\":2,\"ns_per_op\":{\"min\":1.5,\"p50\":2,\"p95\":2.5,"
        "\"p99\":2.5,\"max\":2.5,\"trimmed_mean\":2,\"stddev\":0.5},"
        "\"ops_sec\":500000000,\"ops_sec_floor\":500000000,"
        "\"change_bp\":-125,\"regression\":false}";
    char buf[sizeof expected];
    assert(zbench_report_json(buf, sizeof buf, &s, &c));
    assert(strcmp(buf, expected) == 0);
    for (size_t n = 0; n < sizeof buf; ++n) {
        buf[n] = '!';
        assert(!zbench_report_json(buf, n, &s, &c));
        assert(buf[n] == '!' && (!n || !buf[0]));
    }
    assert(zbench_report_json(buf, sizeof buf, &s, NULL));
    assert(!strstr(buf, "change_bp"));
    s.stddev = NAN;
    assert(!zbench_report_json(buf, sizeof buf, &s, NULL));
}

int main(void)
{
    test_runner();
    test_distribution();
    test_limits();
    test_compare();
    test_json();
    return 0;
}
