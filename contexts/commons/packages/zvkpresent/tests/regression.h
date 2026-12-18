/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVP_REGRESSION_H
#define ZVP_REGRESSION_H
static void wrapper_check(struct zvp_presenter *p, struct scene *s, uint64_t digest)
{
    const struct mock_state before = m;
    uint8_t scratch[1024];
    const struct zvp_house_frame house = {&s->plan,&s->mesh,&s->gpu,s->pipeline,
        s->frame.depth,s->pass.id,s->frame.color_resource,p->generation};
    struct zvp_result result;
    assert(zvp_render_house(p,&house,scratch,sizeof(scratch),&result) == ZVP_OK);
    assert(result.digest == digest && result.draws == 1 && result.gpu.ticks == 500);
    assert(m.draws == before.draws+1 && m.submits == before.submits+1);
    assert(m.presents == before.presents+1 && m.semaphore_signals == before.semaphore_signals+1);
    assert(m.pipelines == before.pipelines+1 && m.sets == before.sets+1);
    assert(m.vertices == before.vertices+1 && m.indices == before.indices+1);
    assert(m.begins == before.begins+1 && m.ends == before.ends+1);
    assert(m.viewports == before.viewports+1 && m.scissors == before.scissors+1);
    assert(m.barriers == before.barriers+s->plan.barrier_count);
}
static void discard_check(struct zvp_presenter *p, struct scene *s)
{
    assert(!s->frame.depth.image && s->plan.barrier_count == 2);
    zfg_scheduled_pass schedule[3] = {
        {.pass_id=0,.queue=ZFG_GRAPHICS,.first_barrier=0,.barrier_count=1},
        {.pass_id=1,.queue=ZFG_GRAPHICS,.first_barrier=1,.barrier_count=1},
        {.pass_id=2,.queue=ZFG_GRAPHICS,.first_barrier=2,.barrier_count=1}
    };
    zfg_barrier barriers[3] = {s->barriers[0],s->barriers[0],s->barriers[1]};
    barriers[1].pass_id = 1;
    barriers[1].old_layout = ZFG_LAYOUT_UNDEFINED;
    barriers[1].src_access = ZFG_ACCESS_COLOR_WRITE;
    barriers[1].flags = ZFG_BARRIER_DISCARD;
    barriers[2].pass_id = 2;
    zfg_plan plan = s->plan;
    plan.passes = schedule; plan.pass_count = plan.pass_capacity = 3;
    plan.barriers = barriers; plan.barrier_count = plan.barrier_capacity = 3;
    uint8_t stream[1024];
    memcpy(stream,s->pass.stream,s->pass.length);
    assert(zcmdbuf_packet_write(stream,ZCMDBUF_OP_BEGIN_PASS,(uint32_t[]){1},1));
    struct zvp_pass passes[2] = {s->pass,s->pass};
    passes[1].id = 1; passes[1].stream = stream;
    struct zvp_frame frame = s->frame;
    frame.plan = &plan; frame.passes = passes; frame.pass_count = 2;
    frame.generation = p->generation;
    const struct mock_state before = m;
    struct zvp_result result;
    assert(zvp_execute(p,&frame,&result) == ZVP_OK);
    assert(result.draws == 2 && m.draws == before.draws+2);
    assert(m.begins == before.begins+2 && m.ends == before.ends+2);
    assert(m.clear_begins == before.clear_begins+2);
    assert(m.discard_barriers == before.discard_barriers+1);
    assert(m.barriers == before.barriers+3 && m.submits == before.submits+1);
    assert(m.presents == before.presents+1);
}
#endif
