/* SPDX-License-Identifier: Apache-2.0 */
#include "ztexstream_internal.h"

static zts_status validate_batch(const zts_manager *m,
                                 const zts_feedback *feedback, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        size_t index = zts_texture_index(m, feedback[i].texture_id);
        if (index == SIZE_MAX || feedback[i].mip >= m->textures[index].mip_count)
            return ZTS_INVALID;
    }
    return ZTS_OK;
}

zts_status ztexstream_feedback(zts_manager *m, uint64_t frame,
                               const zts_feedback *feedback, size_t count)
{
    if (!zts_manager_valid(m)) return ZTS_STATE;
    if (m->frame == UINT64_MAX) return ZTS_OVERFLOW;
    if (frame != m->frame + 1 || (m->queued_frame && m->queued_frame != frame))
        return ZTS_STATE;
    zts_span a = {feedback, count, sizeof *feedback};
    if (!zts_external_disjoint(m, a, (zts_span){0})) return ZTS_INVALID;
    zts_status status = validate_batch(m, feedback, count);
    if (status != ZTS_OK) return status;
    for (size_t i = 0; i < count; ++i) {
        zts_texture *texture = m->textures + zts_texture_index(m, feedback[i].texture_id);
        bool replace = !texture->pending || feedback[i].coverage > texture->pending_coverage;
        if (feedback[i].coverage == texture->pending_coverage && texture->pending &&
            feedback[i].mip < texture->pending_mip) replace = true;
        if (replace) {
            texture->pending_mip = feedback[i].mip;
            texture->pending_coverage = feedback[i].coverage;
            texture->pending = true;
        }
    }
    if (count) m->queued_frame = frame;
    return ZTS_OK;
}

static void smooth_coverage(zts_texture *texture, uint32_t coverage)
{
    uint64_t previous = texture->smoothed_coverage;
    uint64_t sum = 3 * previous + coverage + (coverage > previous ? 3 : 0);
    texture->coverage = coverage;
    texture->smoothed_coverage = (uint32_t)(sum / 4);
    texture->visible = coverage != 0;
}

static void stabilize_target(zts_texture *texture, uint32_t requested)
{
    texture->requested_mip = requested;
    if (!texture->visible) {
        texture->candidate_mip = texture->target_mip;
        texture->candidate_frames = 0;
        return;
    }
    if (!texture->seen_feedback) {
        texture->target_mip = requested;
        texture->seen_feedback = true;
    } else if (requested == texture->target_mip) {
        texture->candidate_frames = 0;
    } else if (requested == texture->candidate_mip) {
        if (texture->candidate_frames < ZTS_HYSTERESIS_FRAMES)
            ++texture->candidate_frames;
        if (texture->candidate_frames >= ZTS_HYSTERESIS_FRAMES)
            texture->target_mip = requested;
    } else {
        texture->candidate_mip = requested;
        texture->candidate_frames = 1;
    }
    if (requested == texture->target_mip) texture->candidate_mip = requested;
}

static void touch_chain(zts_manager *m, size_t index, uint64_t frame)
{
    zts_texture *texture = m->textures + index;
    texture->last_used_frame = frame;
    for (uint32_t mip = texture->target_mip; mip < texture->mip_count; ++mip) {
        zts_mip *entry = zts_mip_at(m, index, mip);
        if (entry->resident) entry->last_used_frame = frame;
    }
}

static void apply_one(zts_manager *m, size_t index)
{
    zts_texture *texture = m->textures + index;
    uint32_t coverage = texture->pending ? texture->pending_coverage : 0;
    smooth_coverage(texture, coverage);
    if (texture->pending) stabilize_target(texture, texture->pending_mip);
    else {
        texture->candidate_mip = texture->target_mip;
        texture->candidate_frames = 0;
    }
    if (texture->visible) touch_chain(m, index, m->frame + 1);
    texture->pending = false;
    texture->pending_mip = 0;
    texture->pending_coverage = 0;
}

void zts_apply_feedback(zts_manager *m)
{
    for (size_t i = 0; i < m->texture_count; ++i) apply_one(m, i);
    m->queued_frame = 0;
}
