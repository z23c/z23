/* SPDX-License-Identifier: Apache-2.0 */
#include "gltf_internal.h"

/* Canonical little-endian fields only. No padding, addresses or payload. */
static uint64_t word(uint64_t h, uint32_t x)
{
    for (unsigned j = 0; j < 4; j++) {
        h = (h ^ (x & 255)) * UINT64_C(1099511628211);
        x >>= 8;
    }
    return h;
}
static uint64_t floats(uint64_t h, const float *v, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        uint32_t bits;
        memcpy(&bits, v + i, 4);
        h = word(h, bits);
    }
    return h;
}
#define ADD(x) h = word(h, (x))
#define RECORDS(name)                                                                              \
    ADD(s->count.name);                                                                            \
    for (uint32_t i = 0; i < s->count.name; i++)
static uint64_t geometry(const Scene *s, uint64_t h)
{
    RECORDS(views)
    {
        const struct zassetio_gltf_view *v = s->data.views + i;
        ADD(v->offset);
        ADD(v->length);
        ADD(v->stride);
    }
    RECORDS(accessors)
    {
        const Accessor *a = s->data.accessors + i;
        ADD(a->view);
        ADD(a->offset);
        ADD(a->count);
        ADD(a->component_type);
        ADD(a->components);
        ADD(a->normalized);
    }
    RECORDS(meshes)
    {
        ADD(s->data.meshes[i].first_primitive);
        ADD(s->data.meshes[i].primitive_count);
        ADD(s->data.meshes[i].first_weight);
        ADD(s->data.meshes[i].weight_count);
    }
    RECORDS(primitives)
    {
        const Primitive *p = s->data.primitives + i;
        ADD(p->position);
        ADD(p->normal);
        ADD(p->texcoord_0);
        ADD(p->joints_0);
        ADD(p->weights_0);
        ADD(p->indices);
        ADD(p->material);
        ADD(p->mode);
        ADD(p->first_target);
        ADD(p->target_count);
    }
    RECORDS(targets)
    {
        const struct zassetio_gltf_target *t = s->data.targets + i;
        ADD(t->position);
        ADD(t->normal);
        ADD(t->tangent);
    }
    return h;
}
static uint64_t appearance(const Scene *s, uint64_t h)
{
    RECORDS(materials)
    {
        const struct zassetio_gltf_material *m = s->data.materials + i;
        h = floats(h, m->base_color_factor, 4);
        h = floats(h, &m->metallic_factor, 1);
        h = floats(h, &m->roughness_factor, 1);
        h = floats(h, m->emissive_factor, 3);
        ADD(m->base_color_texture);
        ADD(m->metallic_roughness_texture);
        ADD(m->normal_texture);
        ADD(m->occlusion_texture);
        ADD(m->emissive_texture);
        ADD(m->alpha_mode);
        h = floats(h, &m->alpha_cutoff, 1);
        ADD(m->double_sided);
    }
    RECORDS(images)
    {
        ADD(s->data.images[i].view);
        ADD(s->data.images[i].mime_type);
        ADD(s->data.images[i].length);
    }
    RECORDS(textures)
    {
        ADD(s->data.textures[i]);
    }
    return h;
}
uint64_t zassetio_gltf_digest(const Scene *s)
{
    if (!s)
        return 0;
    uint64_t h = word(UINT64_C(14695981039346656037), (uint32_t)s->bin_length);
    h = appearance(s, geometry(s, h));
    RECORDS(nodes)
    {
        const Node *n = s->data.nodes + i;
        h = floats(h, n->translation, 3);
        h = floats(h, n->rotation, 4);
        h = floats(h, n->scale, 3);
        h = floats(h, n->matrix, 16);
        ADD(n->mesh);
        ADD(n->skin);
        ADD(n->parent);
        ADD(n->has_matrix);
        ADD(n->first_weight);
        ADD(n->weight_count);
    }
    ADD(s->count.weights);
    h = floats(h, s->data.weights, s->count.weights);
    RECORDS(skins)
    {
        const struct zassetio_gltf_skin *k = s->data.skins + i;
        ADD(k->inverse_bind_matrices);
        ADD(k->skeleton);
        ADD(k->first_joint);
        ADD(k->joint_count);
    }
    RECORDS(joints)
    {
        ADD(s->data.joints[i]);
    }
    RECORDS(animations)
    {
        const struct zassetio_gltf_animation *a = s->data.animations + i;
        ADD(a->first_sampler);
        ADD(a->sampler_count);
        ADD(a->first_channel);
        ADD(a->channel_count);
    }
    RECORDS(samplers)
    {
        const struct zassetio_gltf_sampler *r = s->data.samplers + i;
        ADD(r->input);
        ADD(r->output);
        ADD(r->interpolation);
    }
    RECORDS(channels)
    {
        const struct zassetio_gltf_channel *c = s->data.channels + i;
        ADD(c->sampler);
        ADD(c->node);
        ADD(c->path);
    }
    return h;
}
