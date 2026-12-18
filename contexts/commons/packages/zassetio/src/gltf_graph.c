/* SPDX-License-Identifier: Apache-2.0 */
#include "gltf_internal.h"

static bool unit_rotation(const float *q)
{
    double length2 = 0;
    for (unsigned i = 0; i < 4; i++)
        length2 += (double)q[i] * (double)q[i];
    return length2 >= 0.9998 && length2 <= 1.0002;
}
static bool node_weights(Parser *p, const Token *t, Node *n)
{
    uint32_t count = 0;
    if (n->mesh != NONE) {
        uint32_t first = p->s.data.meshes[n->mesh].first_primitive;
        count = p->s.data.primitives[first].target_count;
    }
    return zio_weights(p, t, count, &n->first_weight, &n->weight_count);
}
bool zio_node(Parser *p, const Token *t)
{
    Node *n = PUSH(p, nodes);
    if (!n)
        return false;
    const Token *mat = zio_field(t, "matrix"), *tr = zio_field(t, "translation"),
                *rot = zio_field(t, "rotation"), *sc = zio_field(t, "scale");
    *n = (Node){.parent = NONE,
                .has_matrix = mat != NULL,
                .rotation = {0, 0, 0, 1},
                .scale = {1, 1, 1},
                .matrix = {[0] = 1, [5] = 1, [10] = 1, [15] = 1}};
    if (mat && (tr || rot || sc))
        return false;
    return zio_option(t, "mesh", &n->mesh, NONE) && ref(n->mesh, p->s.count.meshes) &&
           zio_option(t, "skin", &n->skin, NONE) && zio_vector(mat, n->matrix, 16) &&
           zio_vector(tr, n->translation, 3) && zio_vector(rot, n->rotation, 4) &&
           zio_vector(sc, n->scale, 3) && unit_rotation(n->rotation) && node_weights(p, t, n);
}
static bool joints(Parser *p, const Token *a)
{
    EACH(v, a)
    {
        uint32_t *id = PUSH(p, joints);
        if (!id || !zio_integer(v, id) || *id >= p->s.count.nodes)
            return false;
        for (const Token *prev = a + 1; prev < v; prev++) {
            uint32_t other;
            if (!zio_integer(prev, &other) || other == *id)
                return false;
        }
    }
    return true;
}
bool zio_skin(Parser *p, const Token *t)
{
    struct zassetio_gltf_skin *k = PUSH(p, skins);
    const Token *a = zio_field(t, "joints");
    if (!k || !array(a) || !zio_option(t, "skeleton", &k->skeleton, NONE) ||
        !ref(k->skeleton, p->s.count.nodes) ||
        !zio_option(t, "inverseBindMatrices", &k->inverse_bind_matrices, NONE))
        return false;
    k->first_joint = p->s.count.joints;
    k->joint_count = a->count;
    if (!joints(p, a))
        return false;
    if (k->inverse_bind_matrices == NONE)
        return true;
    if (k->inverse_bind_matrices >= p->s.count.accessors)
        return false;
    const Accessor *m = p->s.data.accessors + k->inverse_bind_matrices;
    return m->components == 16 && m->component_type == ZASSETIO_FLOAT && m->count >= a->count &&
           !p->s.data.views[m->view].stride;
}
static bool children(Scene *s, const Token *a, uint32_t parent)
{
    if (!a)
        return true;
    if (!array(a))
        return false;
    EACH(v, a)
    {
        uint32_t id;
        if (!zio_integer(v, &id) || id >= s->count.nodes || s->data.nodes[id].parent != NONE)
            return false;
        s->data.nodes[id].parent = parent;
    }
    return true;
}
static bool forest(const Scene *s)
{
    for (uint32_t i = 0; i < s->count.nodes; i++) {
        uint32_t id = i;
        for (uint32_t depth = 0; id != NONE; depth++) {
            if (depth >= s->count.nodes)
                return false;
            id = s->data.nodes[id].parent;
        }
    }
    return true;
}
static bool roots(const Scene *s, const Token *root)
{
    const Token *a = zio_field(root, "scenes");
    uint32_t scene;
    if (!zio_option(root, "scene", &scene, NONE) || !ref(scene, a ? a->count : 0))
        return false;
    if (!a)
        return true;
    if (!array(a))
        return false;
    EACH(t, a)
    {
        const Token *nodes = zio_field(t, "nodes");
        if (!kind(t, '{') || (nodes && !array(nodes)))
            return false;
        if (!nodes)
            continue;
        EACH(n, nodes)
        {
            uint32_t id;
            if (!zio_integer(n, &id) || id >= s->count.nodes || s->data.nodes[id].parent != NONE)
                return false;
        }
    }
    return true;
}
static bool skeletons(const Scene *s)
{
    for (uint32_t i = 0; i < s->count.skins; i++) {
        const struct zassetio_gltf_skin *k = s->data.skins + i;
        uint32_t root = NONE;
        for (uint32_t j = 0; j < k->joint_count; j++) {
            uint32_t id = s->data.joints[k->first_joint + j];
            while (id != k->skeleton && s->data.nodes[id].parent != NONE)
                id = s->data.nodes[id].parent;
            if ((k->skeleton != NONE && id != k->skeleton) || (root != NONE && id != root))
                return false;
            root = id;
        }
    }
    return true;
}
bool zio_links(Parser *p, const Token *root)
{
    const Token *a = zio_field(root, "nodes");
    uint32_t i = 0;
    if (a) {
        EACH(t, a)
        {
            const Node *n = p->s.data.nodes + i;
            if (!ref(n->skin, p->s.count.skins) || (n->skin != NONE && n->mesh == NONE) ||
                !children(&p->s, zio_field(t, "children"), i))
                return false;
            i++;
        }
    }
    return forest(&p->s) && skeletons(&p->s) && roots(&p->s, root);
}
static bool sampler(Parser *p, const Token *t)
{
    static const char *const modes[] = {"LINEAR", "STEP", "CUBICSPLINE", NULL};
    struct zassetio_gltf_sampler *r = PUSH(p, samplers);
    const Token *mode = zio_field(t, "interpolation");
    if (!r)
        return false;
    r->interpolation = ZASSETIO_LINEAR;
    return zio_integer(zio_field(t, "input"), &r->input) && r->input < p->s.count.accessors &&
           zio_integer(zio_field(t, "output"), &r->output) && r->output < p->s.count.accessors &&
           (!mode || zio_choice(mode, modes, &r->interpolation));
}
static bool output(const Scene *s, const struct zassetio_gltf_channel *c)
{
    const struct zassetio_gltf_sampler *r = s->data.samplers + c->sampler;
    const Accessor *in = s->data.accessors + r->input, *out = s->data.accessors + r->output;
    const Node *n = s->data.nodes + c->node;
    uint64_t count = in->count;
    if (r->interpolation == ZASSETIO_CUBICSPLINE) {
        if (count < 2)
            return false;
        count *= 3;
    }
    if (c->path == ZASSETIO_WEIGHTS) {
        if (n->mesh == NONE)
            return false;
        uint32_t first = s->data.meshes[n->mesh].first_primitive;
        count *= s->data.primitives[first].target_count;
    } else if (n->has_matrix)
        return false;
    static const uint32_t dims[] = {3, 4, 3, 1};
    if (count != out->count || out->components != dims[c->path] || s->data.views[out->view].stride)
        return false;
    return out->component_type == ZASSETIO_FLOAT ||
           (out->normalized && (c->path == ZASSETIO_ROTATION || c->path == ZASSETIO_WEIGHTS));
}
static bool channel(Parser *p, const Token *t, const struct zassetio_gltf_animation *a)
{
    static const char *const paths[] = {"translation", "rotation", "scale", "weights", NULL};
    struct zassetio_gltf_channel *c = PUSH(p, channels);
    const Token *target = zio_field(t, "target");
    if (!c || !zio_integer(zio_field(t, "sampler"), &c->sampler) ||
        c->sampler >= a->sampler_count || !zio_integer(zio_field(target, "node"), &c->node) ||
        c->node >= p->s.count.nodes || !zio_choice(zio_field(target, "path"), paths, &c->path))
        return false;
    c->sampler += a->first_sampler;
    for (const struct zassetio_gltf_channel *prev = p->s.data.channels + a->first_channel; prev < c;
         prev++)
        if (prev->node == c->node && prev->path == c->path)
            return false;
    return output(&p->s, c);
}
bool zio_animation(Parser *p, const Token *t)
{
    struct zassetio_gltf_animation *a = PUSH(p, animations);
    const Token *samplers = zio_field(t, "samplers"), *channels = zio_field(t, "channels");
    if (!a || !array(samplers) || !array(channels))
        return false;
    a->first_sampler = p->s.count.samplers;
    a->sampler_count = samplers->count;
    a->first_channel = p->s.count.channels;
    a->channel_count = channels->count;
    EACH(v, samplers)
    {
        if (!sampler(p, v))
            return false;
    }
    EACH(v, channels)
    {
        if (!channel(p, v, a))
            return false;
    }
    return true;
}
