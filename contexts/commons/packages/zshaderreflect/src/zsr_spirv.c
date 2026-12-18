/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zsr_internal.h"
#include "zsr_opcodes.h"

#include <string.h>

static bool unicode_scalar(uint32_t code, unsigned tail)
{
    static const uint32_t minimum[] = {0, 0x80, 0x800, 0x10000};
    return code >= minimum[tail] && code <= 0x10ffff &&
           (code < 0xd800 || code > 0xdfff);
}

static bool utf8(const unsigned char *s, size_t n)
{
    for (size_t i = 0; i < n;) {
        uint32_t head = s[i++];
        if (head < 128) continue;
        if (head < 194 || head > 244) return false;
        unsigned tail = head < 224 ? 1 : head < 240 ? 2 : 3;
        uint32_t code = head & (UINT32_C(127) >> (tail + 1));
        if (n - i < tail) return false;
        for (unsigned j = 0; j < tail; ++j) {
            if ((s[i] & 192) != 128) return false;
            code = (code << 6) | (s[i++] & 63);
        }
        if (!unicode_scalar(code, tail)) return false;
    }
    return true;
}

static uint32_t string_end(const zsr_module *m, uint32_t start, uint32_t end)
{
    const unsigned char *s = m->bytes + (size_t)start * 4;
    const unsigned char *nul = memchr(s, 0, (size_t)(end - start) * 4);
    if (!nul) return 0;
    size_t n = (size_t)(nul - s);
    if (!utf8(s, n)) return 0;
    size_t padded = (n / 4 + 1) * 4;
    for (size_t i = n + 1; i < padded; ++i)
        if (s[i]) return 0;
    return start + (uint32_t)(padded / 4);
}

static const struct zsr_operands *enum_rule(uint32_t value, bool mode)
{
    const struct zsr_operands *table = mode ? zsr_executionmode : zsr_decoration;
    size_t count = mode ? sizeof zsr_executionmode / sizeof *table : sizeof zsr_decoration / sizeof *table;
    size_t i = 0;
    while (i < count && table[i].value < value) ++i;
    return i < count && table[i].value == value ? &table[i] : nullptr;
}

static bool enum_string(const zsr_module *m, uint32_t from, uint32_t end,
                        uint32_t value, uint32_t tail)
{
    if (from >= end) return false;
    uint32_t next = string_end(m, from, end);
    if (value == 5834) return next && string_end(m, next, end) == end;
    return next && end - next == tail;
}

static bool enum_form(uint32_t op, const struct zsr_operands *rule)
{
    if (op == OP_DECORATE_STRING || op == OP_MEMBER_STRING) return rule->string != 0;
    if (op == OP_MODE_ID || op == OP_DECORATE_ID) return rule->id != 0;
    return rule->id == 0;
}

static zsr_status enum_operands(const zsr_module *m, uint32_t at, uint32_t op)
{
    uint32_t arg = (op == OP_MEMBER_DECORATE || op == OP_MEMBER_STRING) ? 3 : 2;
    uint32_t value = zsr_word(m, at + arg), end = at + zsr_count(m, at);
    const struct zsr_operands *rule = enum_rule(value, op == OP_MODE || op == OP_MODE_ID);
    if (!rule) return ZSR_UNSUPPORTED;
    if (!enum_form(op, rule)) return ZSR_INVALID_SPIRV;
    if (rule->string)
        return enum_string(m, at + arg + rule->string, end, value, rule->count - rule->string)
               ? ZSR_OK : ZSR_INVALID_SPIRV;
    uint32_t n = end - at - arg - 1;
    if (n < rule->count || (!rule->variable && n != rule->count)) return ZSR_INVALID_SPIRV;
    if (rule->id && !zsr_at(m, zsr_word(m, at + arg + rule->id))) return ZSR_INVALID_SPIRV;
    return ZSR_OK;
}

static size_t opcode_index(uint32_t op)
{
    size_t lo = 0, hi = sizeof zsr_ops / sizeof *zsr_ops;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (zsr_ops[mid].opcode == op) return mid;
        if (zsr_ops[mid].opcode < op) lo = mid + 1;
        else hi = mid;
    }
    return sizeof zsr_ops / sizeof *zsr_ops;
}

static zsr_status index_instruction(zsr_module *m, uint32_t at, uint32_t n)
{
    size_t idx = opcode_index(zsr_op(m, at));
    if (idx == sizeof zsr_ops / sizeof *zsr_ops) return ZSR_UNSUPPORTED;
    if (n < zsr_ops[idx].min || (zsr_ops[idx].max && n > zsr_ops[idx].max))
        return ZSR_INVALID_SPIRV;
    uint32_t text = zsr_ops[idx].string;
    if (text && text < n) {
        uint32_t end = string_end(m, at + text, at + n);
        if (!end || (!zsr_ops[idx].string_tail && end != at + n))
            return ZSR_INVALID_SPIRV;
    }
    uint32_t result = zsr_ops[idx].result;
    if (!result) return ZSR_OK;
    if (result == 2 && !zsr_id_valid(m, zsr_word(m, at + 1))) return ZSR_INVALID_SPIRV;
    uint32_t id = zsr_word(m, at + result);
    if (!zsr_id_valid(m, id) || m->ids[id].instruction) return ZSR_INVALID_SPIRV;
    m->ids[id].instruction = at;
    return ZSR_OK;
}

static zsr_status index_module(zsr_module *m)
{
    bool function = false, memory_model = false;
    for (uint32_t at = 5; at < m->words;) {
        uint32_t n = zsr_count(m, at), op = zsr_op(m, at);
        if (!n || n > m->words - at) return ZSR_INVALID_SPIRV;
        zsr_status status = index_instruction(m, at, n);
        if (status != ZSR_OK) return status;
        switch (op) {
        case OP_MEMORY_MODEL:
            if (memory_model || function) return ZSR_INVALID_SPIRV;
            memory_model = true;
            break;
        case OP_FUNCTION:
        case OP_FUNCTION_END:
            if (function == (op == OP_FUNCTION)) return ZSR_INVALID_SPIRV;
            function = !function;
            break;
        case OP_VARIABLE:
            m->ids[zsr_word(m, at + 2)].global = !function;
            break;
        default:
            break;
        }
        at += n;
    }
    return !function && memory_model ? ZSR_OK : ZSR_INVALID_SPIRV;
}

static zsr_stage_flag execution_stage(uint32_t model)
{
    switch (model) {
    case 0: return ZSR_VERTEX;
    case 4: return ZSR_FRAGMENT;
    case 5: return ZSR_COMPUTE;
    case 5364: return ZSR_TASK;
    case 5365: return ZSR_MESH;
    default: return 0;
    }
}

static zsr_status entry_point(zsr_module *m, uint32_t at, const char *wanted,
                              uint32_t *matches)
{
    uint32_t function = zsr_word(m, at + 2), first = at + 3;
    uint32_t end = at + zsr_count(m, at), interfaces = string_end(m, first, end);
    if (zsr_op(m, zsr_at(m, function)) != OP_FUNCTION) return ZSR_INVALID_SPIRV;
    m->ids[function].entry = true;
    for (uint32_t i = interfaces; i < end; ++i) {
        uint32_t id = zsr_word(m, i);
        if (zsr_op(m, zsr_at(m, id)) != OP_VARIABLE || !m->ids[id].global ||
            m->ids[id].interface_entry == at)
            return ZSR_INVALID_SPIRV;
        m->ids[id].interface_entry = at;
    }
    zsr_stage_flag stage = execution_stage(zsr_word(m, at + 1));
    const char *name = zsr_name(m, first);
    if (!stage || (wanted && strcmp(wanted, name))) return ZSR_OK;
    ++*matches;
    m->entry_offset = at;
    m->entry_function = function;
    m->stage->stage = stage;
    m->stage->entry_point = name;
    return ZSR_OK;
}

static zsr_status member_annotation(zsr_module *m, uint32_t at, zsr_id *id)
{
    if (zsr_op(m, id->instruction) != OP_STRUCT ||
        zsr_word(m, at + 2) >= zsr_count(m, id->instruction) - 2)
        return ZSR_INVALID_SPIRV;
    if (zsr_op(m, at) == OP_MEMBER_DECORATE) {
        zsr_id probe = {0};
        zsr_status status = zsr_annotation(m, at, &probe);
        if (status != ZSR_OK) return status;
    }
    if (!id->members_first) id->members_first = at;
    id->members_end = at + zsr_count(m, at);
    return ZSR_OK;
}

static zsr_status annotate(zsr_module *m, uint32_t at, uint32_t op)
{
    uint32_t id = zsr_word(m, at + 1);
    if (!zsr_at(m, id)) return ZSR_INVALID_SPIRV;
    zsr_id *target = &m->ids[id];
    switch (op) {
    case OP_NAME:
        if (target->name) return ZSR_INVALID_SPIRV;
        target->name = at + 2;
        return ZSR_OK;
    case OP_MEMBER_NAME:
    case OP_MEMBER_DECORATE:
    case OP_MEMBER_STRING:
        return member_annotation(m, at, target);
    case OP_DECORATE_ID: case OP_DECORATE_STRING:
    case OP_DECORATE: {
        zsr_status status = zsr_annotation(m, at, target);
        if (status != ZSR_OK) return status;
        if (zsr_has(target, D_BUILTIN) && target->decorations[D_BUILTIN] == 25) {
            if (m->workgroup_id && m->workgroup_id != id) return ZSR_INVALID_SPIRV;
            m->workgroup_id = id;
        }
        return ZSR_OK;
    }
    default:
        return ZSR_UNSUPPORTED;
    }
}

static bool is_type(const zsr_module *m, uint32_t id)
{
    uint32_t op = zsr_op(m, zsr_at(m, id));
    return (op >= OP_VOID && op <= 38) || op == OP_ACCELERATION;
}

static bool type_list(const zsr_module *m, uint32_t at, uint32_t end)
{
    for (uint32_t i = 2; i < end; ++i)
        if (!is_type(m, zsr_word(m, at + i))) return false;
    return true;
}

static bool type_operands(const zsr_module *m, uint32_t at, uint32_t op)
{
    if (op == OP_POINTER) return is_type(m, zsr_word(m, at + 3));
    if (op == OP_STRUCT || op == OP_FUNCTION_TYPE) return type_list(m, at, zsr_count(m, at));
    if (op == OP_INT)
        return zsr_word(m, at + 2) != 0 && zsr_word(m, at + 3) < 2;
    if (op == OP_FLOAT) return zsr_word(m, at + 2) != 0;
    return zsr_type_components(m, at, op);
}

static bool variable_valid(const zsr_module *m, uint32_t at)
{
    uint32_t p = zsr_at(m, zsr_word(m, at + 1)), sc = zsr_word(m, at + 3);
    uint32_t id = zsr_word(m, at + 2);
    return zsr_op(m, p) == OP_POINTER && zsr_word(m, p + 2) == sc &&
           m->ids[id].global == (sc != SC_FUNCTION) &&
           (zsr_count(m, at) == 4 || zsr_at(m, zsr_word(m, at + 4)));
}

static bool typed_operands(const zsr_module *m, uint32_t at, uint32_t op)
{
    size_t idx = opcode_index(op);
    if (zsr_ops[idx].result == 2 && !is_type(m, zsr_word(m, at + 1))) return false;
    if (op == OP_VARIABLE) return variable_valid(m, at);
    if (op == OP_FORWARD_POINTER)
        return zsr_op(m, zsr_at(m, zsr_word(m, at + 1))) == OP_POINTER;
    if (op == OP_FUNCTION)
        return zsr_op(m, zsr_at(m, zsr_word(m, at + 4))) == OP_FUNCTION_TYPE;
    if (op >= OP_SPEC_TRUE && op <= OP_SPEC) {
        zsr_spec value;
        return zsr_constant(m, at, &value);
    }
    if (op == OP_SPEC_COMPOSITE)
        for (uint32_t i = 3; i < zsr_count(m, at); ++i)
            if (!zsr_at(m, zsr_word(m, at + i))) return false;
    return type_operands(m, at, op);
}

static zsr_status metadata_instruction(zsr_module *m, uint32_t at, uint32_t op)
{
    if (op >= OP_GROUP && op <= OP_GROUP_MEMBER) return ZSR_UNSUPPORTED;
    if (op == OP_NAME || op == OP_MEMBER_NAME) return annotate(m, at, op);
    if (op == OP_DECORATE || op == OP_MEMBER_DECORATE || op == OP_DECORATE_ID ||
        op == OP_DECORATE_STRING || op == OP_MEMBER_STRING) {
        zsr_status status = enum_operands(m, at, op);
        return status == ZSR_OK ? annotate(m, at, op) : status;
    }
    return ZSR_OK;
}

static zsr_status metadata(zsr_module *m, const char *wanted)
{
    uint32_t matches = 0, entries = 0;
    for (uint32_t at = 5; at < m->words; at += zsr_count(m, at)) {
        uint32_t op = zsr_op(m, at);
        if (!typed_operands(m, at, op)) return ZSR_INVALID_SPIRV;
        zsr_status status;
        if (op == OP_ENTRY) {
            ++entries;
            status = entry_point(m, at, wanted, &matches);
        } else {
            status = metadata_instruction(m, at, op);
        }
        if (status != ZSR_OK) return status;
    }
    if (!matches) return ZSR_ENTRY_NOT_FOUND;
    if (matches > 1) return ZSR_AMBIGUOUS_ENTRY;
    if (m->version < 0x00010400 && entries != 1) return ZSR_UNSUPPORTED;
    return ZSR_OK;
}

static zsr_status local_size(zsr_module *m, uint32_t at, uint32_t op)
{
    uint32_t id = zsr_word(m, at + 1), mode = zsr_word(m, at + 2);
    if (!zsr_id_valid(m, id) || !m->ids[id].entry) return ZSR_INVALID_SPIRV;
    if (mode != 17 && mode != 38) return ZSR_OK;
    if (m->ids[id].local_mode || zsr_count(m, at) != 6 || (mode == 38) != (op == OP_MODE_ID))
        return ZSR_INVALID_SPIRV;
    m->ids[id].local_mode = true;
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t size = zsr_word(m, at + 3 + i);
        if (mode == 38) {
            zsr_status status = zsr_dimension(m, size, &size);
            if (status != ZSR_OK) return status;
        }
        if (!size) return ZSR_INVALID_SPIRV;
        if (id == m->entry_function) m->stage->local_size[i] = size;
    }
    return ZSR_OK;
}

static zsr_status legacy_workgroup(zsr_module *m)
{
    uint32_t at = zsr_at(m, m->workgroup_id), op = zsr_op(m, at);
    if (op != OP_CONSTANT_COMPOSITE && op != OP_SPEC_COMPOSITE) return ZSR_UNSUPPORTED;
    zsr_type type;
    if (zsr_count(m, at) != 6 || !zsr_shape(m, zsr_word(m, at + 1), &type) ||
        type.width != 32 || type.components != 3 || type.columns != 1)
        return ZSR_INVALID_SPIRV;
    if (type.scalar != ZSR_UINT && type.scalar != ZSR_SINT)
        return ZSR_INVALID_SPIRV;
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t size;
        zsr_status status = zsr_dimension(m, zsr_word(m, at + 3 + i), &size);
        if (status != ZSR_OK) return status;
        if (!size) return ZSR_INVALID_SPIRV;
        m->stage->local_size[i] = size;
    }
    return ZSR_OK;
}

static zsr_status execution_modes(zsr_module *m)
{
    for (uint32_t at = 5; at < m->words; at += zsr_count(m, at)) {
        uint32_t op = zsr_op(m, at);
        if (op == OP_MODE || op == OP_MODE_ID) {
            zsr_status status = enum_operands(m, at, op);
            if (status == ZSR_OK) status = local_size(m, at, op);
            if (status != ZSR_OK) return status;
        }
    }
    bool workgroup = m->stage->stage == ZSR_COMPUTE || m->stage->stage == ZSR_TASK ||
                     m->stage->stage == ZSR_MESH;
    if (workgroup && m->workgroup_id) return legacy_workgroup(m);
    return workgroup == m->ids[m->entry_function].local_mode ? ZSR_OK : ZSR_INVALID_SPIRV;
}

zsr_status zsr_decode(zsr_module *m, const char *entry)
{
    zsr_status status = index_module(m);
    if (status == ZSR_OK) status = metadata(m, entry);
    if (status == ZSR_OK) status = execution_modes(m);
    return status;
}
