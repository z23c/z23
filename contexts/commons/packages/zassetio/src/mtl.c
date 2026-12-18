/* SPDX-License-Identifier: Apache-2.0 */
#include "text.h"
static struct zassetio_material *zio_mtl_current(
    struct zassetio_material_table *table)
{
    if (table->count == 0)
        return NULL;
    return &table->materials[table->count - 1u];
}

static bool zio_mtl_new(struct zio_span *line,
                        struct zassetio_material_table *table)
{
    struct zassetio_material material = { 0 };
    size_t i;
    zio_trim(line);
    if (line->len == 0 || line->len > ZASSETIO_NAME_MAX)
        return false;
    if (table->count >= table->capacity)
        return false;
    for (i = 0; i < line->len; i++) {
        unsigned char c = (unsigned char)line->data[i];
        if (c < 32u || c == 127u)
            return false;
    }
    for (i = 0; i < table->count; i++) {
        if (strlen(table->materials[i].name) == line->len
            && memcmp(table->materials[i].name, line->data, line->len) == 0)
            return false;
    }
    memcpy(material.name, line->data, line->len);
    material.name[line->len] = '\0';
    material.diffuse[0] = 1.0f;
    material.diffuse[1] = 1.0f;
    material.diffuse[2] = 1.0f;
    material.dissolve = 1.0f;
    table->materials[table->count] = material;
    table->count++;
    return true;
}

static bool zio_mtl_color(struct zio_span *line, float *out)
{
    float values[3];
    size_t i;
    if (out == NULL || !zio_vector(line, 3u, values))
        return false;
    for (i = 0; i < 3u; i++) {
        if (values[i] < 0.0f || values[i] > 1.0f)
            return false;
    }
    memcpy(out, values, sizeof values);
    return true;
}

static bool zio_mtl_scalar(struct zio_span *line, float *out,
                           float maximum, bool invert)
{
    struct zio_span token;
    float value;
    if (out == NULL || !zio_take_word(line, &token))
        return false;
    zio_trim(line);
    if (line->len != 0 || !zio_float(token, &value))
        return false;
    if (value < 0.0f || value > maximum)
        return false;
    *out = invert ? 1.0f - value : value;
    return true;
}

static bool zio_mtl_line(struct zio_span line,
                         struct zassetio_material_table *table)
{
    struct zio_span word;
    struct zassetio_material *material;
    zio_content(&line);
    if (!zio_take_word(&line, &word))
        return true;
    if (zio_word_is(word, "newmtl"))
        return zio_mtl_new(&line, table);
    material = zio_mtl_current(table);
    if (zio_word_is(word, "Kd"))
        return zio_mtl_color(&line, material == NULL ? NULL : material->diffuse);
    if (zio_word_is(word, "Ks"))
        return zio_mtl_color(&line, material == NULL ? NULL : material->specular);
    if (zio_word_is(word, "Ka"))
        return zio_mtl_color(&line, material == NULL ? NULL : material->ambient);
    if (zio_word_is(word, "Ns"))
        return zio_mtl_scalar(&line, material == NULL ? NULL : &material->shininess,
                              1000.0f, false);
    if (zio_word_is(word, "d"))
        return zio_mtl_scalar(&line, material == NULL ? NULL : &material->dissolve,
                              1.0f, false);
    if (zio_word_is(word, "Tr"))
        return zio_mtl_scalar(&line, material == NULL ? NULL : &material->dissolve,
                              1.0f, true);
    return true;
}

bool zassetio_parse_mtl(const char *text, size_t length,
                        struct zassetio_material_table *table)
{
    size_t offset = 0;
    if (table == NULL)
        return false;
    table->count = 0;
    if (text == NULL || table->materials == NULL
        || table->capacity > SIZE_MAX / sizeof *table->materials)
        return false;
    while (offset < length) {
        struct zio_span line;
        if (!zio_next_line(text, length, &offset, &line)
            || !zio_mtl_line(line, table)) {
            table->count = 0;
            return false;
        }
    }
    return true;
}
