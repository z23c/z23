/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zconc/zconc.h"
#include <inttypes.h>
#include <stdio.h>
#include <time.h>

int main(void)
{
    enum { capacity = 64, rounds = 1000000 };
    uint32_t words[capacity];
    zconc_mpmc_slot slots[capacity];
    zconc_spsc s;
    zconc_mpmc m;
    if (!zconc_spsc_init(&s, words, capacity) || !zconc_mpmc_init(&m, slots, capacity))
        return 1;
    uint64_t sum = 0;
    clock_t start = clock();
    for (uint32_t i = 0; i < rounds; ++i) {
        uint32_t a, b;
        if (!zconc_spsc_push(&s, i) || !zconc_spsc_pop(&s, &a) ||
            !zconc_mpmc_push(&m, a) || !zconc_mpmc_pop(&m, &b) || b != i) {
            fputs("queue transfer failed\n", stderr);
            return 1;
        }
        sum += b;
    }
    clock_t end = clock();
    printf("zconc operations=%d checksum=%" PRIu64 "\n", 4 * rounds, sum);
    if (start != (clock_t)-1 && end != (clock_t)-1 && end > start)
        printf("%.0f operations/CPU-second\n", 4.0 * rounds * CLOCKS_PER_SEC / (end - start));
    return sum != (uint64_t)rounds * (rounds - 1) / 2;
}
