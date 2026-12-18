/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static bool data_flags(uint32_t flags)
{
    return flags == 0 || flags == ZD12_DATA_VOLATILE ||
           flags == ZD12_DATA_STATIC_WHILE_SET || flags == ZD12_DATA_STATIC;
}

static bool range_flags(const zd12_range *r)
{
    uint32_t bounds = ZD12_RANGE_VOLATILE | ZD12_RANGE_KEEP_BOUNDS;
    if (r->type == ZD12_RANGE_SAMPLER)
        return (r->flags & ~ZD12_RANGE_VOLATILE) == 0;
    return (r->flags & bounds) != bounds && data_flags(r->flags & ~bounds);
}

static bool table_valid(const zd12_root_param *p)
{
    if (!p->table.ranges || !p->table.count)
        return false;
    const zd12_range *ranges = p->table.ranges;
    bool sampler = ranges[0].type == ZD12_RANGE_SAMPLER;
    uint64_t end = 0;
    for (uint32_t i = 0; i < p->table.count; ++i) {
        const zd12_range *r = &ranges[i];
        if (!r->count || r->type > ZD12_RANGE_SAMPLER ||
            sampler != (r->type == ZD12_RANGE_SAMPLER) || !range_flags(r))
            return false;
        uint64_t start = r->offset == ZD12_RANGE_APPEND ? end : r->offset;
        if (start < end || start >= UINT32_MAX)
            return false;
        end = start + r->count;
        if (r->count != UINT32_MAX &&
            (end > UINT32_MAX || (uint64_t)r->reg + r->count > UINT64_C(0x100000000)))
            return false;
    }
    return true;
}

static uint32_t param_cost(const zd12_root_param *p)
{
    if (p->visibility > 7)
        return 0;
    switch (p->type) {
    case ZD12_TABLE: return table_valid(p) ? 1 : 0;
    case ZD12_CONSTANTS: return p->constants.count;
    case ZD12_CBV: case ZD12_SRV: case ZD12_UAV: return data_flags(p->descriptor.flags) ? 2 : 0;
    default: return 0;
    }
}

static void hash_param(struct zcontract_digest *d, const zd12_root_param *p)
{
    zd12_hash_u32(d, p->type);
    zd12_hash_u32(d, p->visibility);
    if (p->type == ZD12_TABLE) {
        zd12_hash_u32(d, p->table.count);
        for (uint32_t i = 0; i < p->table.count; ++i) {
            const zd12_range *r = &p->table.ranges[i];
            const uint32_t words[] = {r->type, r->count, r->reg, r->space, r->flags, r->offset};
            for (size_t j = 0; j < sizeof(words) / sizeof(words[0]); ++j)
                zd12_hash_u32(d, words[j]);
        }
    } else if (p->type == ZD12_CONSTANTS) {
        zd12_hash_u32(d, p->constants.reg);
        zd12_hash_u32(d, p->constants.space);
        zd12_hash_u32(d, p->constants.count);
    } else {
        zd12_hash_u32(d, p->descriptor.reg);
        zd12_hash_u32(d, p->descriptor.space);
        zd12_hash_u32(d, p->descriptor.flags);
    }
}

typedef struct { uint32_t type, space, reg, count; } binding;

static binding param_binding(const zd12_root_param *p, uint32_t i)
{
    if (p->type == ZD12_TABLE) {
        const zd12_range *r = &p->table.ranges[i];
        return (binding){r->type, r->space, r->reg, r->count};
    }
    if (p->type == ZD12_CONSTANTS)
        return (binding){ZD12_RANGE_CBV, p->constants.space, p->constants.reg, 1};
    uint32_t type = p->type == ZD12_CBV ? ZD12_RANGE_CBV : p->type - ZD12_SRV;
    return (binding){type, p->descriptor.space, p->descriptor.reg, 1};
}

static uint64_t binding_end(binding b)
{
    return b.count == UINT32_MAX ? UINT64_C(0x100000000) : (uint64_t)b.reg + b.count;
}

static bool overlaps(binding a, binding b)
{
    return a.type == b.type && a.space == b.space &&
           a.reg < binding_end(b) && b.reg < binding_end(a);
}

static uint32_t bindings(const zd12_root_param *p)
{
    return p->type == ZD12_TABLE ? p->table.count : 1;
}

static bool conflict(const zd12_root_param *params, uint32_t i)
{
    const zd12_root_param *p = &params[i];
    for (uint32_t j = 0; j <= i; ++j) {
        const zd12_root_param *q = &params[j];
        if (p->visibility && q->visibility && p->visibility != q->visibility)
            continue;
        for (uint32_t a = 0; a < bindings(p); ++a) {
            uint32_t end = j == i ? a : bindings(q);
            for (uint32_t b = 0; b < end; ++b)
                if (overlaps(param_binding(p, a), param_binding(q, b)))
                    return true;
        }
    }
    return false;
}

zd12_result zd12_root_sig_build(const zd12_selection *s, const zd12_root_param *params,
                               uint32_t count, uint32_t flags, zd12_root *out)
{
    const uint32_t direct = ZD12_ROOT_RESOURCE_DIRECT | ZD12_ROOT_SAMPLER_DIRECT;
    if (!s || (!params && count) || !out || (flags & ~0xfffu))
        return ZCONTRACT_INVALID_ARG;
    if (!s->adapter.root11 || ((flags & direct) && !(s->features & ZD12_BINDLESS)))
        return ZCONTRACT_UNSUPPORTED;
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    zd12_hash_u32(&d, 2);
    zd12_hash_u32(&d, count);
    zd12_hash_u32(&d, flags);
    uint32_t dwords = 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t cost = param_cost(&params[i]);
        if (!cost || conflict(params, i))
            return ZCONTRACT_INVALID_ARG;
        if (cost > 64 - dwords)
            return ZCONTRACT_OUT_OF_RANGE;
        dwords += cost;
        hash_param(&d, &params[i]);
    }
    *out = (zd12_root){count, dwords, flags, zcontract_digest_finish(&d)};
    return ZCONTRACT_OK;
}

static uint32_t action_words(uint32_t kind)
{
    switch (kind) {
    case ZD12_DRAW: return 4;
    case ZD12_DRAW_INDEXED: return 5;
    case ZD12_DISPATCH_MESH: return 3;
    default: return 0;
    }
}

static bool constant_window(const zd12_root_param *params, uint32_t count, uint32_t index,
                            uint32_t offset, uint32_t constants)
{
    if (!params || index >= count || params[index].type != ZD12_CONSTANTS)
        return false;
    uint32_t size = params[index].constants.count;
    return size <= 64 && offset <= size && constants <= size - offset;
}

zd12_result zd12_cmd_sig_build(const zd12_selection *s, uint32_t kind,
                              const zd12_root_param *params, uint32_t param_count,
                              uint32_t parameter, uint32_t offset, uint32_t constants,
                              zd12_cmd_sig *out)
{
    uint32_t words = action_words(kind);
    if (!s || !out || !words)
        return ZCONTRACT_INVALID_ARG;
    if (kind == ZD12_DISPATCH_MESH && !(s->features & ZD12_MESH))
        return ZCONTRACT_UNSUPPORTED;
    zd12_cmd_sig sig = {.kind = kind, .stride = words * 4, .argument_count = 1};
    if (constants) {
        if (!constant_window(params, param_count, parameter, offset, constants))
            return ZCONTRACT_OUT_OF_RANGE;
        sig.arguments[0] = (zd12_argument_desc){ZD12_INDIRECT_CONSTANT, {.constant = {
            parameter, offset, constants
        }}};
        sig.stride += constants * 4;
        sig.constants = constants;
        ++sig.argument_count;
    }
    sig.arguments[sig.argument_count - 1].type = kind;
    *out = sig;
    return ZCONTRACT_OK;
}

static bool valid_arguments(const zd12_cmd_sig *sig)
{
    if (!sig->constants)
        return sig->argument_count == 1 && sig->arguments[0].type == sig->kind;
    const zd12_argument_desc *arg = &sig->arguments[0];
    return sig->argument_count == 2 && sig->arguments[1].type == sig->kind &&
           arg->type == ZD12_INDIRECT_CONSTANT && arg->constant.count == sig->constants &&
           arg->constant.parameter < 64 && arg->constant.offset <= 64 - sig->constants;
}

zd12_result zd12_indirect_validate(const zd12_cmd_sig *sig, uint32_t kind,
                                  size_t stride, size_t count, size_t size)
{
    uint32_t words = action_words(kind);
    if (!sig || !words || sig->kind != kind || sig->constants > 64 || !valid_arguments(sig))
        return ZCONTRACT_INVALID_ARG;
    if (stride != (words + sig->constants) * 4 || sig->stride != stride)
        return ZCONTRACT_INVALID_ARG;
    if (count > UINT32_MAX || count > SIZE_MAX / stride)
        return ZCONTRACT_OVERFLOW;
    return count * stride == size ? ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
}

static void encode_records(const unsigned char *record, uint32_t words, const uint32_t *constants,
                           uint32_t per_record, size_t count, unsigned char *out)
{
    for (size_t i = 0; i < count; ++i) {
        for (uint32_t j = 0; j < per_record; ++j, out += 4)
            zd12_put(out, *constants++, 4);
        for (uint32_t j = 0; j < words; ++j, out += 4, record += 4) {
            uint32_t n;
            memcpy(&n, record, sizeof(n));
            zd12_put(out, n, 4);
        }
    }
}

static bool valid_stream_storage(const void *records, const uint32_t *constants,
                                 size_t constant_words, size_t bytes, const unsigned char *out)
{
    return (!bytes || (records && out && (uintptr_t)out % 4 == 0)) &&
           (!constant_words || constants);
}

zd12_result zd12_indirect_encode(const zd12_cmd_sig *sig, uint32_t kind,
                                const void *records, size_t record_stride,
                                const uint32_t *constants, size_t constant_words, size_t count,
                                unsigned char *out, size_t out_size)
{
    uint32_t words = action_words(kind);
    if (!sig || !words || record_stride != words * 4 || !sig->stride)
        return ZCONTRACT_INVALID_ARG;
    if (count > SIZE_MAX / sig->stride)
        return ZCONTRACT_OVERFLOW;
    size_t bytes = count * sig->stride;
    zd12_result rc = zd12_indirect_validate(sig, kind, sig->stride, count, bytes);
    if (rc != ZCONTRACT_OK)
        return rc;
    if (bytes > out_size || constant_words != count * sig->constants)
        return ZCONTRACT_OUT_OF_RANGE;
    if (!valid_stream_storage(records, constants, constant_words, bytes, out))
        return ZCONTRACT_INVALID_ARG;
    encode_records(records, words, constants, sig->constants, count, out);
    return ZCONTRACT_OK;
}
