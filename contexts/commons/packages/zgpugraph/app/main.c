/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgpugraph/zgpugraph.h"
#include <inttypes.h>
#include <stdio.h>

static bool make_graph(struct zgpugraph *graph)
{
    struct zgpugraph_resource_desc transient = {
        .size = 256, .alignment = 64,
        .initial_layout = ZGPUGRAPH_LAYOUT_UNDEFINED,
        .initial_queue = ZGPUGRAPH_QUEUE_GRAPHICS, .transient = true
    };
    struct zgpugraph_resource_desc output = {
        .size = 256, .alignment = 64,
        .initial_layout = ZGPUGRAPH_LAYOUT_UNDEFINED,
        .initial_queue = ZGPUGRAPH_QUEUE_GRAPHICS, .external_output = true
    };
    uint32_t image, result, target, graphics, compute, present;
    if (zgpugraph_init(graph) != ZGPUGRAPH_OK ||
        zgpugraph_add_resource(graph, &transient, &image) != ZGPUGRAPH_OK ||
        zgpugraph_add_resource(graph, &transient, &result) != ZGPUGRAPH_OK ||
        zgpugraph_add_resource(graph, &output, &target) != ZGPUGRAPH_OK ||
        zgpugraph_add_pass(graph, ZGPUGRAPH_QUEUE_GRAPHICS, &graphics) != ZGPUGRAPH_OK ||
        zgpugraph_add_pass(graph, ZGPUGRAPH_QUEUE_ASYNC_COMPUTE, &compute) != ZGPUGRAPH_OK ||
        zgpugraph_add_pass(graph, ZGPUGRAPH_QUEUE_GRAPHICS, &present) != ZGPUGRAPH_OK)
        return false;
    if (zgpugraph_add_edge(graph, graphics, image, ZGPUGRAPH_WRITE,
            ZGPUGRAPH_LAYOUT_COLOR_ATTACHMENT, ZGPUGRAPH_ACCESS_COLOR_WRITE) != ZGPUGRAPH_OK ||
        zgpugraph_add_edge(graph, compute, image, ZGPUGRAPH_READ,
            ZGPUGRAPH_LAYOUT_SHADER_READ, ZGPUGRAPH_ACCESS_SHADER_READ) != ZGPUGRAPH_OK ||
        zgpugraph_add_edge(graph, compute, result, ZGPUGRAPH_WRITE,
            ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_WRITE) != ZGPUGRAPH_OK ||
        zgpugraph_add_edge(graph, present, image, ZGPUGRAPH_READ,
            ZGPUGRAPH_LAYOUT_SHADER_READ, ZGPUGRAPH_ACCESS_SHADER_READ) != ZGPUGRAPH_OK ||
        zgpugraph_add_edge(graph, present, result, ZGPUGRAPH_READ,
            ZGPUGRAPH_LAYOUT_SHADER_READ, ZGPUGRAPH_ACCESS_SHADER_READ) != ZGPUGRAPH_OK ||
        zgpugraph_add_edge(graph, present, target, ZGPUGRAPH_WRITE,
            ZGPUGRAPH_LAYOUT_COLOR_ATTACHMENT, ZGPUGRAPH_ACCESS_COLOR_WRITE) != ZGPUGRAPH_OK ||
        zgpugraph_compile(graph) != ZGPUGRAPH_OK)
        return false;
    return true;
}

static int print_compiled(const struct zgpugraph_compiled *compiled)
{
    for (uint32_t i = 0; i < compiled->pass_count; ++i) {
        const struct zgpugraph_compiled_pass *pass = &compiled->passes[i];
        if (printf("pass=%" PRIu32 " queue=%d barriers=%" PRIu32
                   " waits=%" PRIu32 " signals=%" PRIu32 "\n",
                   pass->id, (int)pass->queue, pass->barrier_count,
                   pass->wait_count, pass->signal_count) < 0)
            return 1;
    }
    for (uint32_t i = 0; i < compiled->allocation_count; ++i) {
        const struct zgpugraph_allocation *a = &compiled->allocations[i];
        if (printf("resource=%" PRIu32 " lifetime=[%" PRIu32 ",%" PRIu32
                   "] offset=%" PRIu64 " size=%" PRIu64 "\n",
                   a->resource, a->first_use, a->last_use, a->offset, a->size) < 0)
            return 1;
    }
    if (printf("heap=%" PRIu64 " digest=%016" PRIx64 "\n",
               compiled->heap_size, compiled->digest) < 0)
        return 1;
    return fflush(stdout) != 0;
}

int main(void)
{
    struct zgpugraph graph;
    if (!make_graph(&graph)) return 1;
    return print_compiled(zgpugraph_get_compiled(&graph));
}
