/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZIO_INTERNAL_H
#define ZIO_INTERNAL_H
#include "zassetio/zassetio.h"
#include <string.h>
typedef struct zassetio_gltf_token Token;
typedef struct zassetio_gltf_scene Scene;
typedef struct zassetio_gltf_accessor Accessor;
typedef struct zassetio_gltf_primitive Primitive;
typedef struct zassetio_gltf_node Node;
typedef struct {
    Scene s;
    const struct zassetio_gltf_limits *limit;
} Parser;
#define NONE UINT32_MAX
#define EACH(item, array)                                                                          \
    for (const Token *item = (array) + 1; item < (array) + (array)->next; item += item->next)
#define PUSH(p, field)                                                                             \
    zio_push((p)->s.data.field, sizeof *(p)->s.data.field, (p)->limit->field, &(p)->s.count.field)
static inline void *zio_push(void *base, size_t width, uint32_t cap, uint32_t *used)
{
    if (!base || *used >= cap || cap > SIZE_MAX / width)
        return NULL;
    return (uint8_t *)base + width * (*used)++;
}
static inline uint32_t zio_word(const uint8_t *b)
{
    return b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
}
static inline bool kind(const Token *t, char c)
{
    return t && *t->start == c;
}
bool zio_json(Parser *, const uint8_t *, size_t);
const Token *zio_field(const Token *, const char *);
bool zio_string_is(const Token *, const char *);
bool zio_integer(const Token *, uint32_t *);
bool zio_option(const Token *, const char *, uint32_t *, uint32_t);
bool zio_vector(const Token *, float *, uint32_t);
bool zio_choice(const Token *, const char *const *, uint32_t *);
bool zio_layout(const Scene *, const Accessor *);
bool zio_validate(const Scene *);
bool zio_weights(Parser *, const Token *, uint32_t, uint32_t *, uint32_t *);
bool zio_mesh(Parser *, const Token *);
bool zio_material(Parser *, const Token *);
bool zio_node(Parser *, const Token *);
bool zio_skin(Parser *, const Token *);
bool zio_animation(Parser *, const Token *);
bool zio_links(Parser *, const Token *);
static inline bool array(const Token *a)
{
    return kind(a, '[') && a->count;
}
static inline bool ref(uint32_t id, uint32_t n)
{
    return id == NONE || id < n;
}
#endif
