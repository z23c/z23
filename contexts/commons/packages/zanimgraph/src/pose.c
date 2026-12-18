/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <float.h>
#include <math.h>

static zp_joint joint(zanim_trs p)
{
    return (zp_joint){p.t.x, p.t.y, p.t.z, {p.r.x, p.r.y, p.r.z, p.r.w}};
}

static zanim_trs trs(zp_joint p)
{
    return (zanim_trs){
        {(float)p.x, (float)p.y, (float)p.z},
        {(float)p.rotation.x, (float)p.rotation.y, (float)p.rotation.z, (float)p.rotation.w},
        {1, 1, 1}
    };
}

static bool clip_pose(const zag_definition *d, const zag_clip *c, double phase,
                      zp_joint *out)
{
    phase = c->loop ? phase - floor(phase) : fmin(phase, 1);
    zanim_trs local[ZSK_MAX_BONES];
    if (zanim_sample_clip(c->channels, d->bone_count, (float)(phase*c->duration),
                         ZANIM_SAMPLE_CLAMP, local))
        return false;
    for (uint32_t i = 0; i < d->bone_count; ++i) out[i] = joint(local[i]);
    return true;
}

zp_point zag_query(const zag_runtime *r)
{
    const zag_state *s = &r->definition->states[r->state];
    if (!s->sample_count) return (zp_point){0};
    return (zp_point){r->values[s->x_param], r->values[s->y_param]};
}

bool zag_play(const zag_runtime *r, zp_point query, zag_playback *p)
{
    const zag_definition *d = r->definition;
    const zag_state *s = &d->states[r->state];
    if (!s->sample_count) {
        const zag_clip *c = &d->clips[s->clip];
        p->rate = 1/c->duration;
        p->loop = c->loop;
        p->markers = c->markers;
        p->marker_count = c->marker_count;
        return true;
    }
    if (!zp_weights(s->points, s->sample_count, query, s->space,
                    p->weights, ZAG_MAX_SAMPLES))
        return false;
    p->rate = 0;
    for (size_t i = 0; i < s->sample_count; ++i)
        p->rate += p->weights[i] / d->clips[s->samples[i]].duration;
    p->loop = true;
    p->markers = s->markers;
    p->marker_count = s->marker_count;
    return p->rate > 0 && isfinite(p->rate);
}

static bool state_pose(const zag_runtime *r, const zag_playback *p, double phase,
                       zp_joint *out)
{
    const zag_definition *d = r->definition;
    const zag_state *s = &d->states[r->state];
    if (!s->sample_count) return clip_pose(d, &d->clips[s->clip], phase, out);

    zp_joint sample[ZSK_MAX_BONES];
    double total = 0;
    for (size_t i = 0; i < s->sample_count; ++i) {
        double w = p->weights[i];
        if (w == 0) continue;
        if (!clip_pose(d, &d->clips[s->samples[i]], phase, sample)) return false;
        if (!total) {
            for (uint32_t j = 0; j < d->bone_count; ++j) out[j] = sample[j];
        } else if (!zp_pose(out, sample, d->bone_count, ZP_SLERP, w/(total+w),
                            nullptr, out, ZSK_MAX_BONES)) {
            return false;
        }
        total += w;
    }
    return total > 0;
}

bool zag_base(const zag_runtime *r, const zag_playback *p, double dt, zp_joint *out)
{
    if (!state_pose(r, p, r->phase + dt*p->rate, out)) return false;
    double time = r->fade_time + dt;
    if (time >= r->fade_duration) return true;
    for (uint32_t i = 0; i < r->definition->bone_count; ++i)
        if (!zag_inertia_apply(r->inertia[i], r->fade_duration, time, &out[i]))
            return false;
    return true;
}

static bool apply_layer(const zag_runtime *r, size_t i, zp_joint *pose)
{
    const zag_definition *d = r->definition;
    const zag_layer *l = &d->layers[i];
    double weight = r->values[l->weight_param];
    if (weight == 0) return true;
    double mask[ZSK_MAX_BONES];
    zp_joint sample[ZSK_MAX_BONES], bind[ZSK_MAX_BONES];
    uint32_t n = d->bone_count;
    if (!zp_mask(l->mask, n, mask, ZSK_MAX_BONES) ||
        !clip_pose(d, &d->clips[l->clip], r->layer_phase[i], sample))
        return false;
    if (l->additive) {
        for (uint32_t j = 0; j < n; ++j) bind[j] = joint(d->bones[j].bind);
        if (!zp_pose(bind, sample, n, ZP_EXTRACT, 1, nullptr, sample, ZSK_MAX_BONES))
            return false;
    }
    zp_mode mode = l->additive ? ZP_APPLY : ZP_SLERP;
    for (uint32_t j = 0; j < n; ++j)
        if (mask[j] > 0 &&
            !zp_pose(&pose[j], &sample[j], 1, mode, weight*mask[j], nullptr, &pose[j], 1))
            return false;
    return true;
}

bool zag_layers(const zag_runtime *r, zp_joint *pose)
{
    for (size_t i = 0; i < r->definition->layer_count; ++i)
        if (!apply_layer(r, i, pose)) return false;
    return true;
}

static bool representable(zp_joint p)
{
    return fabs(p.x) <= FLT_MAX && fabs(p.y) <= FLT_MAX && fabs(p.z) <= FLT_MAX;
}

bool zag_palette(const zag_definition *d, const zp_joint *pose, zanim_trs *local,
                 zanim_trs *world, zsk_bone *out)
{
    zanim_dq palette[ZSK_MAX_BONES];
    for (uint32_t i = 0; i < d->bone_count; ++i) {
        if (!representable(pose[i])) return false;
        local[i] = trs(pose[i]);
    }
    if (zanim_fk(d->bones, local, d->bone_count, world, palette)) return false;
    for (uint32_t i = 0; i < d->bone_count; ++i) {
        zanim_trs p;
        if (zanim_dq_to_trs(palette[i], &p)) return false;
        out[i] = (zsk_bone){{p.r.x, p.r.y, p.r.z, p.r.w}, {p.t.x, p.t.y, p.t.z}};
    }
    return true;
}
