/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include <zbench/zbench.h>

#include <stdio.h>

static void step(void *context)
{
    volatile uint32_t *state = context;
    *state = *state * 1664525u + 1013904223u;
}

int main(void)
{
    uint32_t state = 1;
    zbench_config config = {
        .operation = step, .context = &state,
        .warmup = 10, .samples = 100, .operations = 10000,
    };
    uint64_t ring[100];
    zbench_summary summary;
    char json[512];
    if (!zbench_run(&config, ring, 100, &summary) ||
        !zbench_report_json(json, sizeof json, &summary, NULL)) {
        fputs("Could not time or report the benchmark.\n", stderr);
        return 1;
    }
    return puts(json) == EOF;
}
