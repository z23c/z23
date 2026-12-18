/* SPDX-License-Identifier: Apache-2.0 */
#include "zab_internal.h"

static bool import_nodes(zab_template *t, const struct zassetio_gltf_scene *s)
{
    if (s->count.nodes > ZAB_MAX_NODES)
        return false;
    for (uint32_t i = 0; i < s->count.nodes; ++i) {
        const struct zassetio_gltf_node *source = s->data.nodes + i;
        zab_node *node = t->storage.nodes + i;
        node->parent = source->parent;
        node->mesh = source->mesh;
        node->skin = source->skin;
        if (source->has_matrix) {
            if (!zab_matrix_to_trs(source->matrix, &node->local))
                return false;
        } else {
            memcpy(&node->local.t, source->translation, sizeof source->translation);
            memcpy(&node->local.r, source->rotation, sizeof source->rotation);
            memcpy(&node->local.s, source->scale, sizeof source->scale);
            if (!zab_quat_normalize(&node->local.r))
                return false;
        }
    }
    t->node_count = s->count.nodes;
    return true;
}

static bool mesh_binding(const struct zassetio_gltf_scene *s, uint32_t mesh,
                         uint32_t *node, uint32_t *skin)
{
    bool found = false;
    for (uint32_t i = 0; i < s->count.nodes; ++i) {
        if (s->data.nodes[i].mesh != mesh)
            continue;
        if (found)
            return false;
        found = true;
        *node = i;
        *skin = s->data.nodes[i].skin;
    }
    return found;
}

static bool read_floats(const struct zassetio_gltf_scene *s, uint32_t id,
                        uint32_t components, uint32_t count, float *scratch)
{
    if (id >= s->count.accessors || count > ZAB_MAX_VERTICES)
        return false;
    const struct zassetio_gltf_accessor *a = s->data.accessors + id;
    return a->count == count && a->components == components &&
           zassetio_gltf_read_floats(s, id, scratch, (size_t)count * components);
}

static bool read_vec3(const struct zassetio_gltf_scene *s, uint32_t id,
                      zsk_vec3 *out, uint32_t count, float *scratch, bool optional)
{
    if (id == ZASSETIO_GLTF_NONE)
        return optional;
    if (!read_floats(s, id, 3, count, scratch))
        return false;
    for (uint32_t i = 0; i < count; ++i)
        memcpy(out + i, scratch + i * 3, sizeof *out);
    return true;
}

static bool read_uvs(const struct zassetio_gltf_scene *s, uint32_t id,
                     zsk_uv *out, uint32_t count, float *scratch)
{
    if (id == ZASSETIO_GLTF_NONE)
        return true;
    if (!read_floats(s, id, 2, count, scratch))
        return false;
    for (uint32_t i = 0; i < count; ++i)
        memcpy(out + i, scratch + i * 2, sizeof *out);
    return true;
}

static bool read_joints(const struct zassetio_gltf_scene *s, uint32_t id,
                        zsk_influence *out, uint32_t count, uint32_t joints,
                        float *scratch)
{
    if (!read_floats(s, id, 4, count, scratch))
        return false;
    for (uint32_t i = 0; i < count; ++i) {
        for (unsigned k = 0; k < 4; ++k) {
            float value = scratch[i * 4 + k];
            if (value < 0 || value >= (float)joints || value != floorf(value))
                return false;
            out[i].bone[k] = (uint8_t)value;
        }
    }
    return true;
}

static bool normalize_weights(zsk_influence *out, const float *weights)
{
    float total = 0;
    unsigned largest = 0;
    uint32_t sum = 0;
    for (unsigned k = 0; k < 4; ++k) {
        if (!isfinite(weights[k]) || weights[k] < 0)
            return false;
        total += weights[k];
        if (weights[k] > weights[largest])
            largest = k;
    }
    if (!(total > 0) || !isfinite(total))
        return false;
    for (unsigned k = 0; k < 4; ++k) {
        float value = weights[k] * (float)ZSK_WEIGHT_ONE / total;
        out->weight[k] = (uint16_t)floorf(value + 0.5f);
        sum += out->weight[k];
    }
    int32_t correction = (int32_t)ZSK_WEIGHT_ONE - (int32_t)sum;
    int32_t adjusted = (int32_t)out->weight[largest] + correction;
    if (adjusted < 0 || adjusted > (int32_t)ZSK_WEIGHT_ONE)
        return false;
    out->weight[largest] = (uint16_t)adjusted;
    return true;
}

static bool read_weights(const struct zassetio_gltf_scene *s, uint32_t id,
                         zsk_influence *out, uint32_t count, float *scratch)
{
    if (!read_floats(s, id, 4, count, scratch))
        return false;
    for (uint32_t i = 0; i < count; ++i)
        if (!normalize_weights(out + i, scratch + i * 4))
            return false;
    return true;
}

static bool import_indices(zab_template *t, const struct zassetio_gltf_scene *s,
                           const struct zassetio_gltf_primitive *p, uint32_t vertices)
{
    uint32_t count = vertices;
    if (p->indices != ZASSETIO_GLTF_NONE) {
        if (p->indices >= s->count.accessors)
            return false;
        count = s->data.accessors[p->indices].count;
    }
    if (count > ZAB_MAX_INDICES - t->index_count)
        return false;
    uint32_t *out = t->storage.indices + t->index_count;
    if (p->indices == ZASSETIO_GLTF_NONE) {
        for (uint32_t i = 0; i < count; ++i)
            out[i] = i;
    } else if (!zassetio_gltf_read_indices(s, p->indices, out, count)) {
        return false;
    }
    for (uint32_t i = 0; i < count; ++i)
        if (out[i] >= vertices)
            return false;
    t->index_count += count;
    return true;
}

static bool import_primitive(zab_template *t, const struct zassetio_gltf_scene *s,
                             uint32_t node, uint32_t skin,
                             const struct zassetio_gltf_primitive *p, float *scratch)
{
    if (t->primitive_count >= ZAB_MAX_PRIMITIVES || p->mode != 4 || p->target_count ||
        p->position >= s->count.accessors)
        return false;
    uint32_t count = s->data.accessors[p->position].count;
    if (count > ZAB_MAX_VERTICES - t->vertex_count)
        return false;
    uint32_t first = t->vertex_count, first_index = t->index_count;
    if (!read_vec3(s, p->position, t->storage.positions + first, count, scratch, false) ||
        !read_vec3(s, p->normal, t->storage.normals + first, count, scratch, true) ||
        !read_uvs(s, p->texcoord_0, t->storage.uvs + first, count, scratch) ||
        !import_indices(t, s, p, count))
        return false;
    if (skin != ZASSETIO_GLTF_NONE) {
        if (skin >= s->count.skins ||
            !read_joints(s, p->joints_0, t->storage.influences + first, count,
                         s->data.skins[skin].joint_count, scratch) ||
            !read_weights(s, p->weights_0, t->storage.influences + first, count, scratch))
            return false;
    }
    t->storage.primitives[t->primitive_count] =
        (zab_primitive){node, p->material, skin, first, count,
                        first_index, t->index_count - first_index};
    t->vertex_count += count;
    ++t->primitive_count;
    return true;
}

static bool import_meshes(zab_template *t, const struct zassetio_gltf_scene *s,
                          zab_import_scratch *scratch)
{
    if (s->count.meshes > ZAB_MAX_MESHES)
        return false;
    for (uint32_t i = 0; i < s->count.meshes; ++i) {
        const struct zassetio_gltf_mesh *mesh = s->data.meshes + i;
        uint32_t node = ZAB_NO_INDEX, skin = ZASSETIO_GLTF_NONE;
        if (!mesh_binding(s, i, &node, &skin) ||
            mesh->primitive_count > ZAB_MAX_PRIMITIVES - t->primitive_count)
            return false;
        t->storage.meshes[i] = (zab_mesh){t->primitive_count, mesh->primitive_count};
        for (uint32_t j = 0; j < mesh->primitive_count; ++j)
            if (!import_primitive(t, s, node, skin,
                                  s->data.primitives + mesh->first_primitive + j,
                                  scratch->attribute))
                return false;
    }
    t->mesh_count = s->count.meshes;
    return true;
}

static uint32_t material_image(const struct zassetio_gltf_scene *s, uint32_t texture)
{
    if (texture == ZASSETIO_GLTF_NONE)
        return ZAB_NO_INDEX;
    if (texture >= s->count.textures || s->data.textures[texture] >= s->count.images)
        return s->count.images;
    return s->data.textures[texture];
}

static bool import_material(zab_template *t, const struct zassetio_gltf_scene *s,
                            uint32_t index)
{
    const struct zassetio_gltf_material *source = s->data.materials + index;
    zab_material *out = t->storage.materials + index;
    out->pbr = (zmat_pbr){.metallic = source->metallic_factor,
                          .roughness = source->roughness_factor,
                          .reflectance = 0.5f, .normal_scale = 1, .ao_strength = 1};
    memcpy(out->pbr.base_color, source->base_color_factor, sizeof out->pbr.base_color);
    memcpy(out->pbr.emissive, source->emissive_factor, sizeof out->pbr.emissive);
    out->alpha_mode = source->alpha_mode;
    out->alpha_cutoff = source->alpha_cutoff;
    out->double_sided = source->double_sided;
    out->base_color_image = material_image(s, source->base_color_texture);
    out->metallic_roughness_image = material_image(s, source->metallic_roughness_texture);
    out->normal_image = material_image(s, source->normal_texture);
    out->occlusion_image = material_image(s, source->occlusion_texture);
    out->emissive_image = material_image(s, source->emissive_texture);
    const uint32_t images[] = {out->base_color_image, out->metallic_roughness_image,
                               out->normal_image, out->occlusion_image, out->emissive_image};
    for (unsigned i = 0; i < sizeof images / sizeof *images; ++i)
        if (images[i] != ZAB_NO_INDEX && images[i] >= s->count.images)
            return false;
    return zmat_pbr_validate(&out->pbr);
}

static bool import_materials(zab_template *t, const struct zassetio_gltf_scene *s)
{
    if (s->count.materials > ZAB_MAX_MATERIALS)
        return false;
    for (uint32_t i = 0; i < s->count.materials; ++i)
        if (!import_material(t, s, i))
            return false;
    t->material_count = s->count.materials;
    return true;
}

static bool read_inverse_binds(const struct zassetio_gltf_scene *s,
                               const struct zassetio_gltf_skin *source, float *scratch)
{
    uint32_t id = source->inverse_bind_matrices;
    if (id == ZASSETIO_GLTF_NONE)
        return true;
    if (id >= s->count.accessors)
        return false;
    const struct zassetio_gltf_accessor *a = s->data.accessors + id;
    return a->count == source->joint_count && a->components == 16 &&
           zassetio_gltf_read_floats(s, id, scratch, (size_t)source->joint_count * 16);
}

static bool import_skins(zab_template *t, const struct zassetio_gltf_scene *s,
                         float *scratch)
{
    if (s->count.skins > ZAB_MAX_SKINS || s->count.joints > ZAB_MAX_JOINTS)
        return false;
    for (uint32_t i = 0; i < s->count.skins; ++i) {
        const struct zassetio_gltf_skin *source = s->data.skins + i;
        t->storage.skins[i] = (zab_skin){source->skeleton, t->joint_count, source->joint_count};
        if (!read_inverse_binds(s, source, scratch))
            return false;
        for (uint32_t j = 0; j < source->joint_count; ++j) {
            zab_joint *joint = t->storage.joints + t->joint_count;
            joint->node = s->data.joints[source->first_joint + j];
            joint->inverse_bind = (zanim_trs){.r.w = 1, .s = {1, 1, 1}};
            if (source->inverse_bind_matrices != ZASSETIO_GLTF_NONE &&
                (!zab_matrix_to_trs(scratch + j * 16, &joint->inverse_bind) ||
                 !zab_unit_scale(&joint->inverse_bind.s)))
                return false;
            ++t->joint_count;
        }
    }
    t->skin_count = s->count.skins;
    return true;
}

bool zab_import_geometry(zab_template *t, const struct zassetio_gltf_scene *s,
                         zab_import_scratch *scratch)
{
    return import_nodes(t, s) && import_materials(t, s) &&
           import_meshes(t, s, scratch) && import_skins(t, s, scratch->attribute);
}
