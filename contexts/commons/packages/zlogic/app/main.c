/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zlogic/zlogic.h"

#include <inttypes.h>
#include <stdio.h>

enum { CLOCK = 0, RESET = 1, Q = 2, D = 6, CARRY = 10 };

static uint64_t mix(uint64_t hash, uint64_t x, unsigned bytes)
{
    for (unsigned i = 0; i < bytes; ++i) {
        hash ^= x & 255;
        hash *= UINT64_C(1099511628211);
        x >>= 8;
    }
    return hash;
}

static uint64_t digest(const struct zlg_trace_entry *trace, size_t n)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < n; ++i) {
        hash = mix(hash, trace[i].time_ps, 8);
        hash = mix(hash, trace[i].net_id, 2);
        hash = mix(hash, trace[i].value, 1);
    }
    return hash;
}

static bool check_counter(const struct zlg_trace_entry *trace, size_t n)
{
    unsigned count = 0, seen = 0;
    size_t i = 0;
    for (unsigned edge = 0; edge <= 18; ++edge) {
        uint64_t sample = edge * 10 + 2;
        while (i < n && trace[i].time_ps <= sample) {
            struct zlg_trace_entry e = trace[i++];
            if (e.net_id < Q || e.net_id >= D) continue;
            if (e.time_ps != sample || e.value > ZLG_1) return false;
            unsigned bit = 1u << (e.net_id - Q);
            seen |= bit;
            count = (count & ~bit) | (e.value == ZLG_1 ? bit : 0);
        }
        if (seen != 15 || count != (edge == 18 ? 0 : edge % 16)) return false;
    }
    return true;
}

int main(void)
{
    struct zlg_gate gates[11];
    size_t n = 0;
    gates[n++] = (struct zlg_gate){ZLG_NOT, Q, 0, 0, D, 1};
    for (unsigned i = 0; i < 4; ++i) {
        gates[n++] = (struct zlg_gate){ZLG_DFF, D+i, CLOCK, RESET, Q+i, 2};
        if (!i) continue;
        unsigned carry = i == 1 ? Q : CARRY+i-2;
        gates[n++] = (struct zlg_gate){ZLG_XOR, Q+i, carry, 0, D+i, 1};
        if (i < 3)
            gates[n++] = (struct zlg_gate){ZLG_AND, Q+i, carry, 0, CARRY+i-1, 1};
    }
    struct zlg_trace_entry inputs[38] = {{0, CLOCK, ZLG_0}, {0, RESET, ZLG_1},
                                         {6, RESET, ZLG_0}};
    size_t m = 3;
    for (unsigned i = 1; i <= 17; ++i) {
        inputs[m++] = (struct zlg_trace_entry){10*i, CLOCK, ZLG_1};
        inputs[m++] = (struct zlg_trace_entry){10*i+5, CLOCK, ZLG_0};
    }
    inputs[m++] = (struct zlg_trace_entry){180, RESET, ZLG_1};
    const struct zlg_circuit circuit = {12, gates, n, inputs, m};
    struct zlg_event queue[64];
    struct zlg_trace_entry trace[256];
    struct zlg_result result;
    enum zlg_status status = zlg_run(&circuit, queue, 64, trace, 256, 512, &result);
    if (status != ZLG_OK || !check_counter(trace, result.trace_count)) {
        fprintf(stderr, "counter verification failed (status %d)\n", status);
        return 1;
    }
    printf("counter 0..15..0, 1, reset: %zu transitions, FNV-1a-64 %016" PRIx64 "\n",
           result.trace_count, digest(trace, result.trace_count));
    return 0;
}
