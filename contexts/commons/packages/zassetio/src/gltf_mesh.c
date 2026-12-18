/* SPDX-License-Identifier: Apache-2.0 */
#include "gltf_internal.h"
typedef struct zassetio_gltf_material Material;
static bool factor(const Token *t, float *f, uint32_t n)
{
    if ((n == 1 && kind(t, '[')) || !zio_vector(t, f, n))
        return false;
    for (uint32_t i = 0; i < n; i++)
        if (f[i] < 0 || f[i] > 1)
            return false;
    return true;
}
static bool texture_id(const Token *t, uint32_t *out, uint32_t n)
{
    *out = NONE;
    return !t || (zio_integer(zio_field(t, "index"), out) && *out < n);
}
static bool pbr(const Token *t, Material *m, uint32_t n)
{
    const Token *b = zio_field(t, "pbrMetallicRoughness");
    if (b && !kind(b, '{'))
        return false;
    return factor(zio_field(b, "baseColorFactor"), m->base_color_factor, 4) &&
           factor(zio_field(b, "metallicFactor"), &m->metallic_factor, 1) &&
           factor(zio_field(b, "roughnessFactor"), &m->roughness_factor, 1) &&
           factor(zio_field(t, "emissiveFactor"), m->emissive_factor, 3) &&
           texture_id(zio_field(b, "baseColorTexture"), &m->base_color_texture, n) &&
           texture_id(zio_field(b, "metallicRoughnessTexture"), &m->metallic_roughness_texture,
                      n) &&
           texture_id(zio_field(t, "normalTexture"), &m->normal_texture, n) &&
           texture_id(zio_field(t, "occlusionTexture"), &m->occlusion_texture, n) &&
           texture_id(zio_field(t, "emissiveTexture"), &m->emissive_texture, n);
}
bool zio_material(Parser *p, const Token *t)
{
    static const char *const modes[] = {"OPAQUE", "MASK", "BLEND", NULL};
    Material *m = PUSH(p, materials);
    if (!m)
        return false;
    const Token *alpha = zio_field(t, "alphaMode"), *ds = zio_field(t, "doubleSided"),
                *cut = zio_field(t, "alphaCutoff");
    *m = (Material){.base_color_factor = {1, 1, 1, 1},
                    .metallic_factor = 1,
                    .roughness_factor = 1,
                    .alpha_cutoff = 0.5f,
                    .double_sided = kind(ds, 't')};
    return (!ds || m->double_sided || kind(ds, 'f')) &&
           (!alpha || zio_choice(alpha, modes, &m->alpha_mode)) && !kind(cut, '[') &&
           zio_vector(cut, &m->alpha_cutoff, 1) && m->alpha_cutoff >= 0 &&
           pbr(t, m, p->s.count.textures);
}
enum format { REAL, JOINT, UNIT };
static bool attribute(const Scene *s, uint32_t id, uint32_t n, uint32_t dims, enum format fmt)
{
    if (id == NONE)
        return true;
    if (id >= s->count.accessors)
        return false;
    const Accessor *a = s->data.accessors + id;
    if (a->count != n || a->components != dims || a->offset % 4)
        return false;
    if (a->component_type == ZASSETIO_FLOAT)
        return fmt != JOINT;
    return fmt != REAL && a->normalized == (fmt == UNIT) &&
           (a->component_type == ZASSETIO_UBYTE || a->component_type == ZASSETIO_USHORT);
}
static bool references(const Scene *s, const Token *attrs, uint32_t n)
{
    for (const Token *k = attrs + 1; k < attrs + attrs->next; k += 1 + k[1].next) {
        uint32_t id;
        if (!zio_integer(k + 1, &id) || id >= s->count.accessors ||
            s->data.accessors[id].count != n)
            return false;
    }
    return true;
}
static bool attributes(const Scene *s, const Token *a, Primitive *r)
{
    if (!zio_integer(zio_field(a, "POSITION"), &r->position) || r->position >= s->count.accessors ||
        !zio_option(a, "NORMAL", &r->normal, NONE) ||
        !zio_option(a, "TEXCOORD_0", &r->texcoord_0, NONE) ||
        !zio_option(a, "JOINTS_0", &r->joints_0, NONE) ||
        !zio_option(a, "WEIGHTS_0", &r->weights_0, NONE))
        return false;
    uint32_t n = s->data.accessors[r->position].count;
    return references(s, a, n) && (r->joints_0 == NONE) == (r->weights_0 == NONE) &&
           attribute(s, r->position, n, 3, REAL) && attribute(s, r->normal, n, 3, REAL) &&
           attribute(s, r->texcoord_0, n, 2, UNIT) && attribute(s, r->joints_0, n, 4, JOINT) &&
           attribute(s, r->weights_0, n, 4, UNIT);
}
static bool target(Parser *p, const Token *a, uint32_t n)
{
    struct zassetio_gltf_target *r = PUSH(p, targets);
    if (!r || !kind(a, '{') || !references(&p->s, a, n))
        return false;
    return zio_option(a, "POSITION", &r->position, NONE) &&
           zio_option(a, "NORMAL", &r->normal, NONE) &&
           zio_option(a, "TANGENT", &r->tangent, NONE) &&
           (r->position != NONE || r->normal != NONE || r->tangent != NONE) &&
           attribute(&p->s, r->position, n, 3, REAL) && attribute(&p->s, r->normal, n, 3, REAL) &&
           attribute(&p->s, r->tangent, n, 3, REAL);
}
static bool primitive(Parser *p, const Token *t, Primitive *r)
{
    const Token *a = zio_field(t, "targets");
    if (!attributes(&p->s, zio_field(t, "attributes"), r) || !zio_option(t, "mode", &r->mode, 4) ||
        r->mode > 6 || !zio_option(t, "indices", &r->indices, NONE) ||
        !ref(r->indices, p->s.count.accessors) || !zio_option(t, "material", &r->material, NONE) ||
        !ref(r->material, p->s.count.materials))
        return false;
    r->first_target = p->s.count.targets;
    r->target_count = a ? a->count : 0;
    if (!a)
        return true;
    if (!array(a))
        return false;
    EACH(item, a)
    {
        if (!target(p, item, p->s.data.accessors[r->position].count))
            return false;
    }
    return true;
}
bool zio_mesh(Parser *p, const Token *t)
{
    struct zassetio_gltf_mesh *m = PUSH(p, meshes);
    const Token *a = zio_field(t, "primitives");
    if (!m || !array(a))
        return false;
    m->first_primitive = p->s.count.primitives;
    m->primitive_count = a->count;
    EACH(item, a)
    {
        Primitive *r = PUSH(p, primitives);
        if (!r || !primitive(p, item, r) ||
            r->target_count != p->s.data.primitives[m->first_primitive].target_count)
            return false;
    }
    uint32_t n = p->s.data.primitives[m->first_primitive].target_count;
    return zio_weights(p, t, n, &m->first_weight, &m->weight_count);
}
bool zio_weights(Parser *p, const Token *t, uint32_t n, uint32_t *first, uint32_t *count)
{
    const Token *a = zio_field(t, "weights");
    *first = p->s.count.weights;
    *count = a ? a->count : 0;
    if (!a)
        return true;
    if (!array(a) || a->count != n)
        return false;
    EACH(v, a)
    {
        float *dest = PUSH(p, weights);
        if (!dest || kind(v, '[') || !zio_vector(v, dest, 1))
            return false;
    }
    return true;
}
