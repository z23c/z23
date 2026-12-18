// SPDX-License-Identifier: Apache-2.0
#include "zfac_internal.h"
#include <string.h>

zfac_pose zfac_preset(enum zfac_emotion emotion)
{
    zfac_pose p = {0};
    switch (emotion) {
    case ZFAC_JOY:
        p.w[ZFAC_SMILE_L] = p.w[ZFAC_SMILE_R] = .9;
        p.w[ZFAC_CHEEK_RAISE_L] = p.w[ZFAC_CHEEK_RAISE_R] = .55;
        break;
    case ZFAC_SURPRISE:
        p.w[ZFAC_INNER_RAISE] = p.w[ZFAC_OUTER_RAISE] = .85;
        p.w[ZFAC_LID_RAISE] = .75;
        p.w[ZFAC_JAW_OPEN] = .7;
        break;
    case ZFAC_FOCUS:
        p.w[ZFAC_FURROW] = .45;
        p.w[ZFAC_SQUINT_L] = p.w[ZFAC_SQUINT_R] = .35;
        break;
    case ZFAC_DETERMINED:
        p.w[ZFAC_FURROW] = .8;
        p.w[ZFAC_LIP_PRESS] = .65;
        p.w[ZFAC_CHIN_RAISE] = .25;
        break;
    case ZFAC_SPEAKING:
        p.w[ZFAC_LIPS_PART] = .5;
        p.w[ZFAC_JAW_OPEN] = .25;
        break;
    default:
        break;
    }
    return p;
}

static bool finite_vec(zfac_vec a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}

static bool valid_morph(const zfac_morph *m, size_t vertices)
{
    return m->vertex < vertices && (unsigned)m->first < ZFAC_AU_COUNT &&
           (unsigned)m->second <= ZFAC_AU_COUNT &&
           finite_vec(m->delta.position) && finite_vec(m->delta.normal);
}

static void add(zfac_vec *v, zfac_vec d, double w)
{
    v->x += w * d.x;
    v->y += w * d.y;
    v->z += w * d.z;
}

bool zfac_apply(const zfac_pose *pose, const zfac_morph *morphs, size_t count,
                const zfac_vertex *base, zfac_vertex *out, size_t vertices)
{
    if (!pose || !base || !out || (!morphs && count) || vertices > SIZE_MAX / sizeof *out)
        return false;
    for (size_t i = 0; i < ZFAC_AU_COUNT; ++i) {
        double w = pose->w[i];
        if (!(w >= 0 && w <= 1))
            return false;
    }
    for (size_t i = 0; i < count; ++i)
        if (!valid_morph(&morphs[i], vertices))
            return false;

    memmove(out, base, vertices * sizeof *out);
    for (size_t i = 0; i < count; ++i) {
        const zfac_morph *m = &morphs[i];
        double w = pose->w[m->first];
        if (m->second != ZFAC_AU_COUNT)
            w *= pose->w[m->second];
        if (w > 0) {
            add(&out[m->vertex].position, m->delta.position, w);
            add(&out[m->vertex].normal, m->delta.normal, w);
        }
    }
    return true;
}
