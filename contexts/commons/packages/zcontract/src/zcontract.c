/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcontract/zcontract.h"

#include <string.h>

bool zcontract_abi_compatible(uint32_t major, uint32_t minor)
{
    return major == ZCONTRACT_ABI_MAJOR && minor <= ZCONTRACT_ABI_MINOR;
}

const char *zcontract_err_str(enum zcontract_err error)
{
    static const char *const names[] = {
        "OK", "INVALID_ARG", "OUT_OF_RANGE", "CAPACITY", "DENIED", "NOT_FOUND",
        "STALE_HANDLE", "CORRUPT", "OVERFLOW", "UNSUPPORTED", "DEVICE_LOST"
    };
    static_assert(sizeof names / sizeof names[0] == ZCONTRACT_DEVICE_LOST + 1);
    return (unsigned)error <= ZCONTRACT_DEVICE_LOST ? names[error] : "UNKNOWN";
}

zcontract_handle zcontract_handle_pack(uint32_t index, uint32_t generation, uint8_t type_tag)
{
    if (!type_tag || !generation || generation > ZCONTRACT_GENERATION_MAX)
        return 0;
    return (uint64_t)type_tag << 56 | (uint64_t)generation << 32 | index;
}

struct zcontract_parts zcontract_handle_unpack(zcontract_handle handle)
{
    return (struct zcontract_parts){
        .index = (uint32_t)handle,
        .generation = (uint32_t)(handle >> 32) & ZCONTRACT_GENERATION_MAX,
        .type_tag = (uint8_t)(handle >> 56)
    };
}

bool zcontract_handle_is_valid(zcontract_handle handle)
{
    struct zcontract_parts parts = zcontract_handle_unpack(handle);
    return parts.type_tag != 0 && parts.generation != 0;
}

bool zcontract_handle_must_retire(zcontract_handle handle)
{
    return zcontract_handle_unpack(handle).generation == ZCONTRACT_GENERATION_MAX;
}

enum zcontract_err zcontract_handle_advance(zcontract_handle *handle)
{
    if (!handle)
        return ZCONTRACT_INVALID_ARG;
    if (!zcontract_handle_is_valid(*handle))
        return ZCONTRACT_STALE_HANDLE;
    if (zcontract_handle_must_retire(*handle)) {
        *handle = 0;
        return ZCONTRACT_OVERFLOW;
    }
    *handle += UINT64_C(1) << 32;
    return ZCONTRACT_OK;
}

struct zcontract_allocator zcontract_arena_allocator(struct zcontract_arena_view *arena)
{
    return (struct zcontract_allocator){
        .context = arena,
        .alloc = zcontract_arena_alloc,
        .mark = zcontract_arena_mark,
        .reset = zcontract_arena_reset
    };
}

enum zcontract_err zcontract_arena_alloc(void *context, size_t size, size_t alignment,
                                        struct zcontract_span *out)
{
    struct zcontract_arena_view *arena = context;
    if (!arena || !arena->storage.data || !out || !size)
        return ZCONTRACT_INVALID_ARG;
    if (!alignment || (alignment & (alignment - 1)))
        return ZCONTRACT_INVALID_ARG;
    if (arena->used > arena->storage.size)
        return ZCONTRACT_CORRUPT;

    unsigned char *start = arena->storage.data + arena->used;
    size_t padding = (0 - (uintptr_t)start) & (alignment - 1);
    if (padding > SIZE_MAX - arena->used)
        return ZCONTRACT_OVERFLOW;
    size_t offset = arena->used + padding;
    if (size > SIZE_MAX - offset)
        return ZCONTRACT_OVERFLOW;
    if (offset + size > arena->storage.size)
        return ZCONTRACT_CAPACITY;

    *out = (struct zcontract_span){arena->storage.data + offset, size};
    arena->used = offset + size;
    return ZCONTRACT_OK;
}

size_t zcontract_arena_mark(const void *context)
{
    const struct zcontract_arena_view *arena = context;
    return arena ? arena->used : SIZE_MAX;
}

enum zcontract_err zcontract_arena_reset(void *context, size_t mark)
{
    struct zcontract_arena_view *arena = context;
    if (!arena || !arena->storage.data)
        return ZCONTRACT_INVALID_ARG;
    if (arena->used > arena->storage.size)
        return ZCONTRACT_CORRUPT;
    if (mark > arena->used)
        return ZCONTRACT_OUT_OF_RANGE;
    arena->used = mark;
    return ZCONTRACT_OK;
}

enum zcontract_err zcontract_lifecycle_transition(enum zcontract_lifecycle *state,
                                                  enum zcontract_lifecycle next)
{
    if (!state || (unsigned)*state > ZCONTRACT_DESTROYED || (unsigned)next > ZCONTRACT_DESTROYED)
        return ZCONTRACT_INVALID_ARG;
    if ((unsigned)next != (unsigned)*state + 1)
        return ZCONTRACT_DENIED;
    *state = next;
    return ZCONTRACT_OK;
}

void zcontract_digest_init(struct zcontract_digest *digest)
{
    if (digest)
        digest->value = UINT64_C(14695981039346656037);
}

enum zcontract_err zcontract_digest_update(struct zcontract_digest *digest,
                                          const void *bytes, size_t size)
{
    if (!digest || (!bytes && size))
        return ZCONTRACT_INVALID_ARG;
    const unsigned char *data = bytes;
    for (size_t i = 0; i < size; ++i)
        digest->value = (digest->value ^ data[i]) * UINT64_C(1099511628211);
    return ZCONTRACT_OK;
}

uint64_t zcontract_digest_finish(const struct zcontract_digest *digest)
{
    return digest ? digest->value : 0;
}

static_assert(ZCONTRACT_ABI_MAJOR == 1 && ZCONTRACT_ABI_MINOR == 1,
              "Update the capability manifest for the new ABI");
static const char manifest[] =
    "{\"name\":\"zcontract\",\"abi\":{\"major\":1,\"minor\":1},"
    "\"handle\":{\"index_bits\":32,\"generation_bits\":24,\"type_bits\":8},"
    "\"memory\":\"caller-owned\",\"allocator\":\"bump-mark-reset\","
    "\"lifecycle\":\"strict\",\"digest\":\"fnv1a-64\"}";

size_t zcontract_description_size(void)
{
    return sizeof manifest;
}

enum zcontract_err zcontract_describe_json(char *out, size_t capacity)
{
    if (!out)
        return ZCONTRACT_INVALID_ARG;
    if (capacity < sizeof manifest)
        return ZCONTRACT_CAPACITY;
    memcpy(out, manifest, sizeof manifest);
    return ZCONTRACT_OK;
}
