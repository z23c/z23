/* SPDX-License-Identifier: Apache-2.0 */
#include "zab_internal.h"

static bool wrap_time(float time, const zab_clip *clip, int mode, float *out)
{
    float span = clip->end_time - clip->start_time;
    if (!isfinite(span))
        return false;
    if (mode == ZANIM_SAMPLE_CLAMP || !(span > 0)) {
        if (time < clip->start_time)
            time = clip->start_time;
        if (time > clip->end_time)
            time = clip->end_time;
        *out = time;
        return true;
    }
    float u = (time - clip->start_time) / span;
    if (!isfinite(u))
        return false;
    u -= floorf(u);
    if (u < 0)
        u += 1;
    *out = clip->start_time + u * span;
    return true;
}

static bool sample_custom(zab_instance *instance, const zab_clip *clip, float time)
{
    zab_template *asset = instance->asset;
    if (!wrap_time(time, clip, instance->sample_mode, &time))
        return false;
    for (uint32_t i = 0; i < clip->track_count; ++i) {
        const zab_track *track = asset->storage.tracks + clip->first_track + i;
        float value[4];
        if (track->interpolation == ZASSETIO_LINEAR)
            continue;
        if (track->node >= asset->node_count ||
            !zab_sample_track(asset, track, time, value) ||
            !zab_apply_track(instance->local + track->node, track->path, value))
            return false;
    }
    return true;
}

static bool sample_locals(zab_instance *instance, float time)
{
    zab_template *asset = instance->asset;
    for (uint32_t i = 0; i < asset->node_count; ++i)
        instance->local[i] = asset->storage.nodes[i].local;
    if (instance->clip == ZAB_NO_INDEX)
        return true;
    if (instance->clip >= asset->clip_count)
        return false;
    const zab_clip *clip = asset->storage.clips + instance->clip;
    for (uint32_t i = 0; i < clip->channel_count; ++i) {
        const zab_node_channel *channel = asset->storage.channels + clip->first_channel + i;
        if (channel->node >= asset->node_count ||
            zanim_sample_clip(&channel->channel, 1, time, instance->sample_mode,
                              instance->local + channel->node))
            return false;
    }
    return sample_custom(instance, clip, time);
}

static bool sync_scene(zab_instance *instance, float time)
{
    for (uint32_t i = 0; i < instance->asset->node_count; ++i) {
        zanim_trs *pose = instance->local + i;
        float position[3], rotation[4], scale[3];
        memcpy(position, &pose->t, sizeof position);
        memcpy(rotation, &pose->r, sizeof rotation);
        memcpy(scale, &pose->s, sizeof scale);
        if (!zscene_node_set_local_trs(instance->scene, instance->nodes[i],
                                       position, rotation, scale))
            return false;
    }
    union zscene_prop_value property = {.i64 = instance->clip == ZAB_NO_INDEX ?
                                               -1 : (int64_t)instance->clip};
    if (!zscene_prop_set(instance->scene, instance->root, "zab.clip",
                         ZSCENE_PROP_I64, &property))
        return false;
    property = (union zscene_prop_value){.f32 = time};
    return zscene_prop_set(instance->scene, instance->root, "zab.time",
                           ZSCENE_PROP_F32, &property) &&
           zscene_update_world_transforms(instance->scene);
}

static bool scene_world(const zab_instance *instance, uint32_t node, zanim_trs *out)
{
    if (node >= instance->asset->node_count)
        return false;
    float position[3], rotation[4], scale[3];
    if (!zscene_node_get_world_trs(instance->scene, instance->nodes[node],
                                   position, rotation, scale))
        return false;
    memcpy(&out->t, position, sizeof position);
    memcpy(&out->r, rotation, sizeof rotation);
    memcpy(&out->s, scale, sizeof scale);
    return true;
}

static bool make_bones(zab_instance *instance)
{
    for (uint32_t i = 0; i < instance->asset->joint_count; ++i) {
        const zab_joint *joint = instance->asset->storage.joints + i;
        zanim_trs world;
        if (!scene_world(instance, joint->node, &world) || !zab_unit_scale(&world.s))
            return false;
        zanim_trs palette = zab_trs_multiply(world, joint->inverse_bind);
        if (!zab_unit_scale(&palette.s) || !zab_quat_normalize(&palette.r))
            return false;
        memcpy(instance->bones[i].rotation, &palette.r, sizeof instance->bones[i].rotation);
        memcpy(&instance->bones[i].translation, &palette.t,
               sizeof instance->bones[i].translation);
    }
    return true;
}

static bool skin_primitive(zab_instance *instance, const zab_primitive *primitive)
{
    if (primitive->skin >= instance->asset->skin_count)
        return false;
    const zab_skin *skin = instance->asset->storage.skins + primitive->skin;
    if (!skin->joint_count || skin->joint_count > ZSK_MAX_BONES ||
        skin->first_joint > instance->asset->joint_count ||
        skin->joint_count > instance->asset->joint_count - skin->first_joint)
        return false;
    uint32_t first = primitive->first_vertex;
    zsk_rig rig = {instance->bones + skin->first_joint, skin->joint_count,
                   instance->asset->storage.influences + first};
    zsk_vertices input = {instance->asset->storage.positions + first,
                          instance->asset->storage.normals + first,
                          primitive->vertex_count};
    zsk_output output = {instance->positions + first, instance->normals + first};
    return zsk_skin_lbs(&rig, &input, &output) == ZSK_OK;
}

static bool static_primitive(zab_instance *instance, const zab_primitive *primitive)
{
    zanim_trs world;
    if (!scene_world(instance, primitive->node, &world) ||
        fabsf(world.s.x) < 1e-8f || fabsf(world.s.y) < 1e-8f ||
        fabsf(world.s.z) < 1e-8f)
        return false;
    for (uint32_t i = 0; i < primitive->vertex_count; ++i) {
        uint32_t at = primitive->first_vertex + i;
        instance->positions[at] =
            zab_transform_point(world, instance->asset->storage.positions[at]);
        instance->normals[at] =
            zab_transform_normal(world, instance->asset->storage.normals[at]);
        if (!isfinite(instance->positions[at].x) || !isfinite(instance->positions[at].y) ||
            !isfinite(instance->positions[at].z))
            return false;
    }
    return true;
}

static bool evaluate_primitives(zab_instance *instance)
{
    for (uint32_t i = 0; i < instance->asset->primitive_count; ++i) {
        const zab_primitive *primitive = instance->asset->storage.primitives + i;
        if (primitive->first_vertex > instance->vertex_count ||
            primitive->vertex_count > instance->vertex_count - primitive->first_vertex)
            return false;
        bool ok = primitive->skin == ZAB_NO_INDEX ? static_primitive(instance, primitive)
                                                  : skin_primitive(instance, primitive);
        if (!ok)
            return false;
    }
    return true;
}

bool zab_instance_evaluate(zab_instance *instance, float time)
{
    if (!instance || !instance->live || !instance->asset || !instance->scene ||
        !isfinite(time))
        return false;
    if (!sample_locals(instance, time) || !sync_scene(instance, time) ||
        !make_bones(instance) || !evaluate_primitives(instance))
        return false;
    instance->time = time;
    return true;
}

static void restore_instance(zab_instance *instance, const zanim_trs *local,
                             uint32_t clip, float time)
{
    instance->clip = clip;
    memcpy(instance->local, local, instance->asset->node_count * sizeof *local);
    if (sync_scene(instance, time) && make_bones(instance) && evaluate_primitives(instance))
        instance->time = time;
}

bool zab_instance_set_clip(zab_instance *instance, uint32_t clip, float time)
{
    if (!instance || !instance->live || !instance->asset || !isfinite(time) ||
        (clip != ZAB_NO_INDEX && clip >= instance->asset->clip_count))
        return false;
    zanim_trs local[ZAB_MAX_NODES];
    uint32_t previous_clip = instance->clip;
    float previous_time = instance->time;
    memcpy(local, instance->local, instance->asset->node_count * sizeof *local);
    instance->clip = clip;
    if (zab_instance_evaluate(instance, time))
        return true;
    restore_instance(instance, local, previous_clip, previous_time);
    return false;
}
