/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zshaderreflect/zshaderreflect.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

enum { STAGE_COUNT = 3, GRAPHICS_STAGE_COUNT = 2, FIXTURE_CAPACITY = 4096 };

typedef struct {
    unsigned char bytes[FIXTURE_CAPACITY];
    zsr_binding bindings[4];
    zsr_io inputs[4], outputs[4];
    zsr_spec specs[4];
} demo_buffers;

static zsr_status load(zsr_stage_flag flag, demo_buffers *buffers, zsr_stage *stage)
{
    zsr_id scratch[128];
    size_t length = zsr_fixture(flag, buffers->bytes, sizeof(buffers->bytes));
    if (length == 0 || length > sizeof(buffers->bytes))
        return ZSR_CAPACITY;
    *stage = (zsr_stage){
        .bindings = buffers->bindings, .binding_capacity = 4,
        .inputs = buffers->inputs, .input_capacity = 4,
        .outputs = buffers->outputs, .output_capacity = 4,
        .specs = buffers->specs, .spec_capacity = 4,
    };
    return zsr_reflect(buffers->bytes, length, NULL, scratch, 128, stage);
}

int main(void)
{
    const zsr_stage_flag flags[STAGE_COUNT] = {ZSR_VERTEX, ZSR_FRAGMENT, ZSR_COMPUTE};
    demo_buffers buffers[STAGE_COUNT];
    zsr_stage stages[STAGE_COUNT];
    for (size_t i = 0; i < STAGE_COUNT; ++i) {
        zsr_status status = load(flags[i], &buffers[i], &stages[i]);
        if (status != ZSR_OK) {
            fprintf(stderr, "shader fixture %u failed: %s\n",
                    (unsigned)flags[i], zsr_status_string(status));
            return EXIT_FAILURE;
        }
    }
    zsr_binding bindings[8];
    zsr_pipeline_layout layout = {.bindings = bindings, .binding_capacity = 8};
    zsr_status status = zsr_merge(stages, GRAPHICS_STAGE_COUNT, &layout);
    if (status != ZSR_OK) {
        fprintf(stderr, "graphics layout failed: %s\n", zsr_status_string(status));
        return EXIT_FAILURE;
    }
    printf("graphics FNV-1a=%016" PRIx64 " bindings=%zu push=%" PRIu32 " bytes\n",
           layout.hash, layout.binding_count, layout.push_constant_size);
    const zsr_stage *compute = &stages[GRAPHICS_STAGE_COUNT];
    printf("compute local size=%" PRIu32 "x%" PRIu32 "x%" PRIu32 "\n",
           compute->local_size[0], compute->local_size[1], compute->local_size[2]);
    return EXIT_SUCCESS;
}
