/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Two seconds of irregular frames driving one falling entity.
 */
#include "zruntime/zruntime.h"

#include <stdio.h>

typedef struct {
    zrt_world *world;
    zrt_tx *tx;
    float height, speed;
} scene;

static int fall(void *user, const zrt_tick *tick)
{
    scene *s = user;
    s->speed -= (float)(9.81 * tick->fixed_dt_s);
    s->height += (float)(s->speed * tick->fixed_dt_s);
    return 0;
}

static int publish(void *user, const zrt_tick *tick)
{
    scene *s = user;
    zrt_command cmd = {
        .type = tick->frame_id == 0 ? ZRT_CMD_SPAWN : ZRT_CMD_SET_TRANSFORM,
        .entity_id = 1, .asset_id = 1,
        .xf = { .position = { 0, s->height, 0 }, .rotation = { 0, 0, 0, 1 },
                .scale = { 1, 1, 1 } }
    };
    return zrt_tx_push(s->tx, &cmd) == ZRT_OK ? 0 : 1;
}

int main(void)
{
    static zrt_entity live[8], scratch[8];
    static zrt_command queue[8];
    zrt_world world;
    zrt_tx tx;
    zrt_pacer pacer;
    zrt_pipeline pipeline;
    scene s = { .world = &world, .tx = &tx, .height = 100.0f };
    const zrt_pacer_config cfg = {
        .tick_hz = 120, .max_substeps = 8, .max_dt_s = 0.1
    };
    if (zrt_world_init(&world, live, 8) != ZRT_OK ||
        zrt_tx_init(&tx, queue, 8) != ZRT_OK ||
        zrt_pacer_init(&pacer, &cfg) != ZRT_OK ||
        zrt_pipeline_init(&pipeline) != ZRT_OK ||
        zrt_pipeline_add(&pipeline, ZRT_PHASE_FIXED_PHYSICS, 1, fall, &s) !=
            ZRT_OK ||
        zrt_pipeline_add(&pipeline, ZRT_PHASE_POST_FRAME, 2, publish, &s) !=
            ZRT_OK)
        return 1;
    zrt_runtime rt = { .pacer = &pacer, .pipeline = &pipeline, .tx = &tx,
                       .world = &world, .scratch = scratch };
    static const double deltas[4] = { 0.008, 0.016, 0.033, 0.0105 };
    for (int i = 0; i < 120; i++) {
        zrt_frame frame;
        zrt_status status = zrt_runtime_frame(&rt, deltas[i % 4], &frame);
        if (status != ZRT_OK) {
            fprintf(stderr, "frame %d: %s\n", i, zrt_status_name(status));
            return 1;
        }
    }
    printf("frames=%llu ticks=%llu height=%.3f world=%016llx\n",
           (unsigned long long)pacer.frame_id,
           (unsigned long long)pacer.tick_id, (double)s.height,
           (unsigned long long)zrt_world_digest(&world));
    return 0;
}
