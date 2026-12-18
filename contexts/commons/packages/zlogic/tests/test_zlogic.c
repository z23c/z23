/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zlogic/zlogic.h"

#include <assert.h>
#include <stdio.h>

static struct zlg_event queue[512];
static struct zlg_trace_entry trace[512];
static struct zlg_result result;

static void run(struct zlg_circuit c)
{
    assert(zlg_run(&c, queue, 512, trace, 512, 1024, &result) == ZLG_OK);
}

static enum zlg_val evaluate(enum zlg_kind kind, enum zlg_val a,
                             enum zlg_val b, enum zlg_val c)
{
    struct zlg_gate gate = {kind, 0, 1, 2, 3, 1};
    struct zlg_trace_entry inputs[] = {{0, 0, a}, {0, 1, b}, {0, 2, c}};
    run((struct zlg_circuit){4, &gate, 1, inputs, 3});
    return result.nets[3];
}

static void truth_tables(void)
{
    static const char tables[][17] = {
        "11110000XXXXXXXX", "000001XX0XXX0XXX", "01XX1111X1XXX1XX",
        "01XX10XXXXXXXXXX", "111110XX1XXX1XXX", "10XX0000X0XXX0XX",
        "00001111XXXXXXXX", "Z0XXZ1XXZXXXZXXX"
    };
    for (int k = ZLG_NOT; k <= ZLG_BUF_TRI; ++k)
        for (int i = 0; i < 16; ++i)
            assert("01XZ"[evaluate(k, i/4, i%4, ZLG_0)] == tables[k][i]);
    for (int i = 0; i < 16; ++i) {
        assert("01XZ"[evaluate(ZLG_MUX2, i/4, i%4, ZLG_1)] == "01XX"[i%4]);
        for (int c = ZLG_X; c <= ZLG_Z; ++c)
            assert("01XZ"[evaluate(ZLG_MUX2, i/4, i%4, c)] == "0XXXX1XXXXXXXXXX"[i]);
    }
}

static void timing(unsigned a, unsigned b, unsigned carry)
{
    uint64_t arrival[29] = {0};
    for (size_t i = 0; i < result.trace_count; ++i)
        arrival[trace[i].net_id] = trace[i].time_ps;
    uint64_t t = 0;
    for (unsigned i = 0; i < 4; ++i) {
        unsigned x = (a >> i) & 1, y = (b >> i) & 1;
        uint64_t later = t > 1 ? t : 1;
        assert(arrival[11+5*i] == later + 1);
        /* A controlling zero can settle the carry AND before its other input. */
        if (x & y) t = 2;
        else if (x ^ y) t = (carry ? later : t) + 2;
        else t = (!carry && !t) ? 2 : 3;
        assert(arrival[13+5*i] == t);
        carry = (x+y+carry) >> 1;
    }
}

static void adder(unsigned a, unsigned b, unsigned cin)
{
    struct zlg_gate gates[20];
    struct zlg_trace_entry inputs[9] = {{0, 8, cin}};
    for (unsigned i = 0; i < 4; ++i) {
        unsigned p = 9 + 5*i, carry = p-1;
        inputs[1+i] = (struct zlg_trace_entry){0, i, (a >> i) & 1};
        inputs[5+i] = (struct zlg_trace_entry){0, i+4, (b >> i) & 1};
        gates[5*i] = (struct zlg_gate){ZLG_XOR, i, i+4, 0, p, 1};
        gates[5*i+1] = (struct zlg_gate){ZLG_AND, i, i+4, 0, p+1, 1};
        gates[5*i+2] = (struct zlg_gate){ZLG_XOR, p, carry, 0, p+2, 1};
        gates[5*i+3] = (struct zlg_gate){ZLG_AND, p, carry, 0, p+3, 1};
        gates[5*i+4] = (struct zlg_gate){ZLG_OR, p+1, p+3, 0, p+4, 1};
    }
    run((struct zlg_circuit){29, gates, 20, inputs, 9});
    unsigned sum = a+b+cin;
    for (unsigned i = 0; i < 4; ++i)
        assert(result.nets[11+5*i] == ((sum >> i) & 1));
    assert(result.nets[28] == sum >> 4);
    uint64_t last = trace[result.trace_count-1].time_ps;
    assert(last <= 9);
    timing(a, b, cin);
}

static void flip_flop(void)
{
    struct zlg_gate gate = {ZLG_DFF, 0, 1, 2, 3, 2};
    struct zlg_trace_entry inputs[] = {
        {0, 2, ZLG_1}, {0, 0, ZLG_1}, {1, 1, ZLG_0}, {3, 1, ZLG_1},
        {4, 2, ZLG_0}, {5, 1, ZLG_Z}, {6, 1, ZLG_1}, {7, 1, ZLG_0},
        {8, 1, ZLG_1}, {9, 0, ZLG_0}, {11, 1, ZLG_0}, {15, 2, ZLG_1}
    };
    run((struct zlg_circuit){4, &gate, 1, inputs, sizeof inputs / sizeof *inputs});
    const uint64_t times[] = {2, 10, 17};
    size_t count = 0;
    for (size_t i = 0; i < result.trace_count; ++i) {
        if (trace[i].net_id != 3) continue;
        assert(count < 3);
        assert(trace[i].time_ps == times[count]);
        assert(trace[i].value == (count == 1 ? ZLG_1 : ZLG_0));
        ++count;
    }
    assert(count == 3);
}

static void waveform(void)
{
    struct zlg_gate gate = {ZLG_NOT, 0, 0, 0, 1, 5};
    struct zlg_trace_entry inputs[] = {
        {3, 0, ZLG_1}, {1, 0, ZLG_0}, {3, 0, ZLG_0}, {4, 0, ZLG_0}
    };
    struct zlg_trace_entry expected[] = {
        {1, 0, ZLG_0}, {3, 0, ZLG_1}, {3, 0, ZLG_0},
        {6, 1, ZLG_1}, {8, 1, ZLG_0}, {8, 1, ZLG_1}
    };
    run((struct zlg_circuit){2, &gate, 1, inputs, 4});
    assert(result.trace_count == 6 && result.events == 7);
    for (size_t i = 0; i < 6; ++i) {
        assert(trace[i].time_ps == expected[i].time_ps);
        assert(trace[i].net_id == expected[i].net_id);
        assert(trace[i].value == expected[i].value);
    }
}

static void reject(struct zlg_circuit c, enum zlg_status expected)
{
    result.trace_count = 99;
    assert(zlg_run(&c, queue, 512, trace, 512, 32, &result) == expected);
    assert(!result.events && !result.trace_count);
    for (unsigned i = 0; i < ZLG_MAX_NETS; ++i) assert(!result.nets[i]);
}

static void errors(void)
{
    struct zlg_gate gate = {ZLG_NOT, 0, 0, 0, 0, 1};
    struct zlg_trace_entry inputs[] = {{0, 0, ZLG_0}, {1, 0, ZLG_1}};
    struct zlg_circuit c = {1, &gate, 1, inputs, 1};
    reject(c, ZLG_ERR_EVENT_LIMIT);
    for (unsigned i = 0; i < 32; ++i)
        assert(!trace[i].time_ps && !trace[i].value && !trace[i].net_id);
    assert(zlg_run(&c, queue, 1, trace, 1, 3, &result) == ZLG_ERR_TRACE);
    c.input_count = 2;
    assert(zlg_run(&c, queue, 1, trace, 1, 3, &result) == ZLG_ERR_QUEUE);
    c.input_count = 1;
    inputs[0].time_ps = UINT64_MAX;
    reject(c, ZLG_ERR_TIME);
    inputs[0].net_id = 1;
    reject(c, ZLG_ERR_ARGUMENT);
    inputs[0] = (struct zlg_trace_entry){0, 0, 4};
    reject(c, ZLG_ERR_ARGUMENT);
    inputs[0].value = ZLG_1;
    gate.delay_ps = 0;
    reject(c, ZLG_ERR_ARGUMENT);
    gate.delay_ps = 1;
    gate.out = 1;
    reject(c, ZLG_ERR_ARGUMENT);
    gate.out = 0;
    gate.kind = 99;
    reject(c, ZLG_ERR_ARGUMENT);
}

static void bounds(void)
{
    struct zlg_circuit c = {.net_count = 1};
    assert(zlg_run(NULL, queue, 1, trace, 1, 1, &result) == ZLG_ERR_ARGUMENT);
    assert(zlg_run(&c, NULL, 1, trace, 1, 1, &result) == ZLG_ERR_ARGUMENT);
    assert(zlg_run(&c, queue, 1, NULL, 1, 1, &result) == ZLG_ERR_ARGUMENT);
    assert(zlg_run(&c, queue, 1, trace, 1, 1, NULL) == ZLG_ERR_ARGUMENT);
    reject((struct zlg_circuit){.net_count = 129}, ZLG_ERR_ARGUMENT);
    reject((struct zlg_circuit){.net_count = 1, .gate_count = 1}, ZLG_ERR_ARGUMENT);
    reject((struct zlg_circuit){.net_count = 1, .input_count = 1}, ZLG_ERR_ARGUMENT);
    struct zlg_gate gates[128];
    for (unsigned i = 0; i < 128; ++i)
        gates[i] = (struct zlg_gate){ZLG_MUX2, 0, 1, 2, 127, 1};
    struct zlg_trace_entry input = {0, 0, ZLG_0};
    c = (struct zlg_circuit){128, gates, 128, &input, 1};
    run(c);
    assert(result.events == 129);
    c.gate_count = 129;
    reject(c, ZLG_ERR_ARGUMENT);
}

int main(void)
{
    truth_tables();
    for (unsigned a = 0; a < 16; ++a)
        for (unsigned b = 0; b < 16; ++b)
            for (unsigned cin = 0; cin < 2; ++cin) adder(a, b, cin);
    flip_flop();
    waveform();
    errors();
    bounds();
    puts("zlogic: truth tables, 512 sums, waveform and limits passed");
    return 0;
}
