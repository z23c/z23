/* SPDX-License-Identifier: Apache-2.0 */
#include "zwrt_internal.h"

static void observe(const zwrt_frame *f, zwrt_phase phase, uint64_t tick)
{
    if (f->hooks.phase)
        f->hooks.phase(f->hooks.context, phase, tick);
}

static zwrt_driver driver(const zwrt_hooks *hooks, zwrt_kind kind)
{
    switch (kind) {
    case ZWRT_AVATAR: return hooks->avatar;
    case ZWRT_PROP: return hooks->rigid_body;
    case ZWRT_VEHICLE: return hooks->vehicle;
    case ZWRT_AIRCRAFT: return hooks->aircraft;
    default: return NULL;
    }
}

static bool advance(zwrt_world *w, const zwrt_hooks *hooks, bool animate)
{
    for (uint32_t i = 0; i < w->cap; i++) {
        zwrt_handle h;
        zwrt_entity e;
        if (!zwrt_handle_at(w, i, &h) || !zwrt_get(w, h, &e))
            continue;
        zwrt_kind kind = e.kind;
        zwrt_driver fn = animate ? hooks->animate : driver(hooks, kind);
        if (fn)
            fn(hooks->context, w->live.tick, h, &e);
        if (!animate && kind <= ZWRT_AIRCRAFT) {
            if (fn && !zwrt_valid_entity(&e))
                return false;
            for (int k = 0; k < 3; k++)
                e.world_pos[k] += e.vel[k] / ZWRT_HZ;
        }
        if (kind != e.kind || !zwrt_valid_entity(&e))
            return false;
        zwrt_store(&w->live, i, &e);
    }
    return true;
}

static uint32_t accumulate(zwrt_world *w, uint64_t ns)
{
    const uint64_t second = 1000000000;
    uint64_t fraction = (ns % second) * ZWRT_HZ + w->live.remainder;
    uint64_t steps = (ns / second) * ZWRT_HZ + fraction / second;
    w->live.remainder = (uint32_t)(fraction % second);
    return steps > w->max_substeps ? w->max_substeps : (uint32_t)steps;
}

static bool simulate(zwrt_world *w, zwrt_frame *f, uint32_t *issued)
{
    observe(f, ZWRT_INPUT, w->live.tick);
    observe(f, ZWRT_TX_APPLY, w->live.tick);
    if (!zwrt_apply(w, f->edits, f->edit_count) || w->live.count > f->capacity)
        return false;
    uint32_t steps = accumulate(w, f->elapsed_ns);
    if (steps > UINT64_MAX - w->live.tick)
        return false;
    /* Driver callbacks may retain tentative handles even if a tick fails. */
    *issued = w->issued;
    for (uint32_t i = 0; i < steps; i++) {
        w->live.tick++;
        observe(f, ZWRT_PHYSICS_FIXED_STEP, w->live.tick);
        if (!advance(w, &f->hooks, false))
            return false;
        observe(f, ZWRT_ANIMATION, w->live.tick);
        if (f->hooks.animate && !advance(w, &f->hooks, true))
            return false;
    }
    f->steps = steps;
    return true;
}

static void render(const zwrt_world *w, zwrt_frame *f)
{
    observe(f, ZWRT_VISIBILITY_CULL, w->live.tick);
    f->visible = zwrt_cull(w, &f->camera, f->out);
    observe(f, ZWRT_RENDER_EXTRACT, w->live.tick);
    zwrt_sort(f->out, f->visible);
    f->lights = 0;
    for (uint32_t i = 0; i < f->visible; i++)
        f->lights += f->out[i].kind == ZWRT_LIGHT;
    observe(f, ZWRT_AUDIO_MIX, w->live.tick);
    observe(f, ZWRT_TELEMETRY, w->live.tick);
}

bool zwrt_run(zwrt_world *w, zwrt_frame *f)
{
    if (!w || !w->live.blocks || w->busy || !f || !f->out ||
        !zwrt_valid_camera(&f->camera) || f->edit_count > w->edit_budget ||
        (f->edit_count && !f->edits))
        return false;
    zwrt_frame frame = *f;
    w->busy = true;
    zwrt_world next = *w;
    zwrt_stage(&next);
    if (!simulate(&next, &frame, &w->issued)) {
        w->busy = false;
        return false;
    }
    if (frame.edit_count) {
        next.scratch = w->prior;
        next.prior = w->live;
        next.undoable = true;
    }
    *w = next;
    render(w, &frame);
    f->steps = frame.steps;
    f->visible = frame.visible;
    f->lights = frame.lights;
    w->busy = false;
    return true;
}
