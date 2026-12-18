/* SPDX-License-Identifier: Apache-2.0 */
#include "gltf_internal.h"

static bool buffer(Parser *p, const Token *root, const struct zassetio_glb_view *v)
{
    const Token *a = zio_field(root, "buffers");
    if (!a)
        return !v->bin_length;
    uint32_t n;
    if (!v->bin || !array(a) || a->count != 1 || zio_field(a + 1, "uri") ||
        !zio_integer(zio_field(a + 1, "byteLength"), &n) || !n || n > v->bin_length ||
        v->bin_length - n > 3)
        return false;
    for (size_t i = n; i < v->bin_length; i++)
        if (v->bin[i])
            return false;
    p->s.bin = v->bin;
    p->s.bin_length = n;
    return true;
}
static bool stride(const Token *t, uint32_t n)
{
    return !zio_field(t, "byteStride") || (n >= 4 && n <= 252 && !(n % 4));
}
static bool view(Parser *p, const Token *t)
{
    struct zassetio_gltf_view *v = PUSH(p, views);
    uint32_t id, target;
    if (!v || !zio_integer(zio_field(t, "buffer"), &id) || id ||
        !zio_integer(zio_field(t, "byteLength"), &v->length) || !v->length ||
        !zio_option(t, "byteOffset", &v->offset, 0) ||
        !zio_option(t, "byteStride", &v->stride, 0) || !zio_option(t, "target", &target, NONE))
        return false;
    if (target != NONE && target != 34962 && target != 34963)
        return false;
    if (!stride(t, v->stride))
        return false;
    return v->offset <= p->s.bin_length && v->length <= p->s.bin_length - v->offset;
}
static bool extrema(const Token *t, uint32_t n)
{
    float lo[16], hi[16];
    const Token *min = zio_field(t, "min"), *max = zio_field(t, "max");
    if ((min && !array(min)) || (max && !array(max)) || !zio_vector(min, lo, n) ||
        !zio_vector(max, hi, n))
        return false;
    if (min && max)
        for (uint32_t i = 0; i < n; i++)
            if (lo[i] > hi[i])
                return false;
    return true;
}
static bool accessor(Parser *p, const Token *t)
{
    static const char *const types[] = {"SCALAR", "VEC2", "VEC3", "VEC4", "MAT4", NULL};
    Accessor *a = PUSH(p, accessors);
    uint32_t type;
    if (!a || zio_field(t, "sparse") || !zio_integer(zio_field(t, "bufferView"), &a->view) ||
        !zio_integer(zio_field(t, "componentType"), &a->component_type) ||
        !zio_integer(zio_field(t, "count"), &a->count) ||
        !zio_option(t, "byteOffset", &a->offset, 0) ||
        !zio_choice(zio_field(t, "type"), types, &type))
        return false;
    a->components = type == 4 ? 16 : type + 1;
    const Token *norm = zio_field(t, "normalized");
    a->normalized = kind(norm, 't');
    return (!norm || a->normalized || kind(norm, 'f')) && extrema(t, a->components) &&
           zio_layout(&p->s, a);
}
static bool image(Parser *p, const Token *t)
{
    static const char *const mime[] = {"image/png", "image/jpeg", "image/ktx2", "image/webp", NULL};
    struct zassetio_gltf_image *i = PUSH(p, images);
    if (!i || zio_field(t, "uri") || !zio_integer(zio_field(t, "bufferView"), &i->view) ||
        i->view >= p->s.count.views || !zio_choice(zio_field(t, "mimeType"), mime, &i->mime_type))
        return false;
    const struct zassetio_gltf_view *v = p->s.data.views + i->view;
    i->data = p->s.bin + v->offset;
    i->length = v->length;
    return !v->stride;
}
static bool wrapping(const Token *t, const char *key)
{
    uint32_t mode;
    return zio_option(t, key, &mode, 10497) && (mode == 10497 || mode == 33071 || mode == 33648);
}
static bool texture_sampler(Parser *p, const Token *t)
{
    (void)p;
    uint32_t mag, min;
    if (!zio_option(t, "magFilter", &mag, 9729) || !zio_option(t, "minFilter", &min, 9729))
        return false;
    return (mag == 9728 || mag == 9729) &&
           (min == 9728 || min == 9729 || (min >= 9984 && min <= 9987)) && wrapping(t, "wrapS") &&
           wrapping(t, "wrapT");
}
static bool texture(Parser *p, const Token *t)
{
    uint32_t *i = PUSH(p, textures), sampler;
    const Token *a = zio_field(p->s.data.tokens, "samplers");
    const Token *ext = zio_field(t, "extensions");
    const Token *src = zio_field(t, "source");
    if (!src)
        src = zio_field(zio_field(ext, "KHR_texture_basisu"), "source");
    if (!src)
        src = zio_field(zio_field(ext, "EXT_texture_webp"), "source");
    return i && zio_integer(src, i) && *i < p->s.count.images &&
           zio_option(t, "sampler", &sampler, NONE) && ref(sampler, a ? a->count : 0);
}
static bool tables(Parser *p, const Token *root)
{
    static const struct {
        const char *name;
        bool (*parse)(Parser *, const Token *);
    } entries[] = {{"samplers", texture_sampler}, {"bufferViews", view},
                   {"accessors", accessor},       {"images", image},
                   {"textures", texture},         {"materials", zio_material},
                   {"meshes", zio_mesh},          {"nodes", zio_node},
                   {"skins", zio_skin},           {"animations", zio_animation}};
    for (size_t i = 0; i < sizeof entries / sizeof *entries; i++) {
        const Token *a = zio_field(root, entries[i].name);
        if (!a)
            continue;
        if (!array(a))
            return false;
        EACH(t, a)
        {
            if (!kind(t, '{') || !entries[i].parse(p, t))
                return false;
        }
    }
    return true;
}
static bool asset(const Token *root)
{
    const Token *meta = zio_field(root, "asset"), *min = zio_field(meta, "minVersion");
    const Token *required = zio_field(root, "extensionsRequired");
    if (required) {
        if (!array(required))
            return false;
        EACH(t, required)
        if (!zio_string_is(t, "KHR_texture_basisu") && !zio_string_is(t, "EXT_texture_webp"))
            return false;
    }
    return zio_string_is(zio_field(meta, "version"), "2.0") && (!min || zio_string_is(min, "2.0"));
}
bool zassetio_parse_gltf(const struct zassetio_glb_view *v,
                         const struct zassetio_gltf_limits *limits,
                         const struct zassetio_gltf_buffers *storage, Scene *out)
{
    if (!out)
        return false;
    *out = (Scene){0};
    if (!v || !limits || !storage || v->bin_length > UINT32_MAX)
        return false;
    Parser p = {.s.data = *storage, .limit = limits};
    const Token *root = storage->tokens;
    if (!zio_json(&p, v->json, v->json_length) || !asset(root) || !buffer(&p, root, v) ||
        !tables(&p, root) || !zio_links(&p, root) || !zio_validate(&p.s))
        return false;
    p.s.data.tokens = NULL;
    *out = p.s;
    return true;
}
