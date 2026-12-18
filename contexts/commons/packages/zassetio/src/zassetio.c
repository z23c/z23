/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "text.h"
struct zio_corner {
    uint32_t position;
    uint32_t normal;
    uint32_t uv;
};

static bool zio_index(struct zio_span token, size_t count, uint32_t *out)
{
    size_t i = 0;
    bool negative = false;
    uint64_t value = 0;
    const uint64_t limit = (uint64_t)UINT32_MAX + 1u;
    if (i < token.len && (token.data[i] == '+' || token.data[i] == '-')) {
        negative = token.data[i] == '-';
        i++;
    }
    if (i == token.len)
        return false;
    for (; i < token.len; i++) {
        unsigned digit;
        if (token.data[i] < '0' || token.data[i] > '9')
            return false;
        digit = (unsigned)(token.data[i] - '0');
        if (value > (limit - digit) / 10u)
            return false;
        value = value * 10u + digit;
    }
    if (value == 0 || value > count)
        return false;
    if (negative)
        *out = (uint32_t)(count - (size_t)value);
    else
        *out = (uint32_t)(value - 1u);
    return true;
}

static bool zio_parse_corner(struct zio_span token, size_t positions,
                             size_t normals, size_t uvs,
                             struct zio_corner *corner)
{
    size_t slash1 = token.len;
    size_t slash2 = token.len;
    size_t i;
    struct zio_span part;
    for (i = 0; i < token.len; i++) {
        if (token.data[i] == '/') {
            if (slash1 == token.len)
                slash1 = i;
            else if (slash2 == token.len)
                slash2 = i;
            else
                return false;
        }
    }
    part.data = token.data;
    part.len = slash1;
    if (!zio_index(part, positions, &corner->position))
        return false;
    corner->normal = ZASSETIO_NO_ATTRIBUTE;
    corner->uv = ZASSETIO_NO_ATTRIBUTE;
    if (slash1 == token.len)
        return true;
    if (slash2 == token.len) {
        part.data = token.data + slash1 + 1u;
        part.len = token.len - slash1 - 1u;
        return zio_index(part, uvs, &corner->uv);
    }
    if (slash2 > slash1 + 1u) {
        part.data = token.data + slash1 + 1u;
        part.len = slash2 - slash1 - 1u;
        if (!zio_index(part, uvs, &corner->uv))
            return false;
    }
    part.data = token.data + slash2 + 1u;
    part.len = token.len - slash2 - 1u;
    return zio_index(part, normals, &corner->normal);
}

static void zio_mesh_reset(struct zassetio_mesh *mesh)
{
    mesh->position_count = 0;
    mesh->normal_count = 0;
    mesh->uv_count = 0;
    mesh->vertex_count = 0;
    mesh->index_count = 0;
}

static bool zio_storage(const void *data, size_t capacity)
{
    return data != NULL || capacity == 0;
}

static bool zio_mesh_args(const struct zassetio_mesh *mesh)
{
    return mesh->vertices != NULL && mesh->indices != NULL
           && zio_storage(mesh->position_data, mesh->position_capacity)
           && zio_storage(mesh->normal_data, mesh->normal_capacity)
           && zio_storage(mesh->uv_data, mesh->uv_capacity)
           && mesh->position_capacity <= SIZE_MAX / (3u * sizeof(float))
           && mesh->normal_capacity <= SIZE_MAX / (3u * sizeof(float))
           && mesh->uv_capacity <= SIZE_MAX / (2u * sizeof(float))
           && mesh->vertex_capacity <= SIZE_MAX / sizeof *mesh->vertices
           && mesh->index_capacity <= SIZE_MAX / sizeof *mesh->indices;
}

static bool zio_obj_attribute(struct zio_span *line, float *data,
                              size_t capacity, size_t *count,
                              size_t dimensions)
{
    float values[3];
    size_t i;
    if (!zio_vector(line, dimensions, values))
        return false;
    if (*count >= capacity || *count >= UINT32_MAX)
        return false;
    for (i = 0; i < dimensions; i++)
        data[*count * dimensions + i] = values[i];
    (*count)++;
    return true;
}

static bool zio_mesh_vertex(struct zassetio_mesh *mesh,
                            const struct zio_corner *corner, uint32_t *out)
{
    size_t i;
    size_t n = mesh->vertex_count;
    struct zassetio_vertex *vertex;
    for (i = 0; i < n; i++) {
        if (mesh->vertices[i].position_index == corner->position
            && mesh->vertices[i].normal_index == corner->normal
            && mesh->vertices[i].uv_index == corner->uv) {
            *out = (uint32_t)i;
            return true;
        }
    }
    if (n >= mesh->vertex_capacity || n >= UINT32_MAX)
        return false;
    vertex = &mesh->vertices[n];
    memcpy(vertex->position, mesh->position_data + (size_t)corner->position * 3u,
           3u * sizeof(float));
    vertex->normal[0] = 0.0f;
    vertex->normal[1] = 0.0f;
    vertex->normal[2] = 0.0f;
    vertex->uv[0] = 0.0f;
    vertex->uv[1] = 0.0f;
    if (corner->normal != ZASSETIO_NO_ATTRIBUTE)
        memcpy(vertex->normal, mesh->normal_data + (size_t)corner->normal * 3u,
               3u * sizeof(float));
    if (corner->uv != ZASSETIO_NO_ATTRIBUTE)
        memcpy(vertex->uv, mesh->uv_data + (size_t)corner->uv * 2u,
               2u * sizeof(float));
    vertex->position_index = corner->position;
    vertex->normal_index = corner->normal;
    vertex->uv_index = corner->uv;
    *out = (uint32_t)n;
    mesh->vertex_count = n + 1u;
    return true;
}

static bool zio_mesh_triangle(struct zassetio_mesh *mesh,
                              const struct zio_corner *a,
                              const struct zio_corner *b,
                              const struct zio_corner *c)
{
    uint32_t ia, ib, ic;
    size_t n = mesh->index_count;
    if (mesh->index_capacity < 3u || n > mesh->index_capacity - 3u)
        return false;
    if (!zio_mesh_vertex(mesh, a, &ia) || !zio_mesh_vertex(mesh, b, &ib)
        || !zio_mesh_vertex(mesh, c, &ic))
        return false;
    mesh->indices[n] = ia;
    mesh->indices[n + 1u] = ib;
    mesh->indices[n + 2u] = ic;
    mesh->index_count = n + 3u;
    return true;
}

static bool zio_obj_face(struct zio_span *line, struct zassetio_mesh *mesh)
{
    struct zio_span token;
    struct zio_corner first, previous, current;
    bool have_triangle = false;
    if (!zio_take_word(line, &token))
        return false;
    if (!zio_parse_corner(token, mesh->position_count, mesh->normal_count,
                          mesh->uv_count, &first))
        return false;
    if (!zio_take_word(line, &token))
        return false;
    if (!zio_parse_corner(token, mesh->position_count, mesh->normal_count,
                          mesh->uv_count, &previous))
        return false;
    while (zio_take_word(line, &token)) {
        if (!zio_parse_corner(token, mesh->position_count, mesh->normal_count,
                              mesh->uv_count, &current))
            return false;
        if (!zio_mesh_triangle(mesh, &first, &previous, &current))
            return false;
        previous = current;
        have_triangle = true;
    }
    return have_triangle;
}

static bool zio_obj_line(struct zio_span line, struct zassetio_mesh *mesh)
{
    struct zio_span word;
    zio_content(&line);
    if (!zio_take_word(&line, &word))
        return true;
    if (zio_word_is(word, "v"))
        return zio_obj_attribute(&line, mesh->position_data,
                                 mesh->position_capacity,
                                 &mesh->position_count, 3u);
    if (zio_word_is(word, "vn"))
        return zio_obj_attribute(&line, mesh->normal_data,
                                 mesh->normal_capacity, &mesh->normal_count, 3u);
    if (zio_word_is(word, "vt"))
        return zio_obj_attribute(&line, mesh->uv_data, mesh->uv_capacity,
                                 &mesh->uv_count, 2u);
    if (zio_word_is(word, "f"))
        return zio_obj_face(&line, mesh);
    return true;
}

bool zassetio_parse_obj(const char *text, size_t length,
                        struct zassetio_mesh *mesh)
{
    size_t offset = 0;
    if (mesh == NULL)
        return false;
    zio_mesh_reset(mesh);
    if (text == NULL || !zio_mesh_args(mesh))
        return false;
    while (offset < length) {
        struct zio_span line;
        if (!zio_next_line(text, length, &offset, &line)
            || !zio_obj_line(line, mesh)) {
            zio_mesh_reset(mesh);
            return false;
        }
    }
    return true;
}
