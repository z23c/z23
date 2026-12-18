/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zpersistence/zpersistence.h"

#include <float.h>
#include <string.h>

static_assert(sizeof(double) == 8 && DBL_MANT_DIG == 53 && DBL_MAX_EXP == 1024);

static void pack(uint8_t *p, uint64_t value, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        p[i] = (uint8_t)(value >> (8 * i));
}

static uint64_t unpack(const uint8_t *p, size_t n)
{
    uint64_t value = 0;
    for (size_t i = 0; i < n; ++i)
        value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static bool valid_field(const zpers_field *f)
{
    return f->type >= ZPERS_I64 && f->type <= ZPERS_BYTES &&
           (f->type != ZPERS_BYTES || f->bytes.len <= ZPERS_BYTES_MAX);
}

static bool valid_record(const zpers_record *r)
{
    if (!r || r->count > ZPERS_FIELDS)
        return false;
    for (size_t i = 0; i < r->count; ++i) {
        if (!valid_field(&r->fields[i]))
            return false;
        if (i && r->fields[i - 1].key >= r->fields[i].key)
            return false;
    }
    return true;
}

const zpers_field *zpers_get(const zpers_record *r, uint32_t key)
{
    if (valid_record(r))
        for (size_t i = 0; i < r->count; ++i)
            if (r->fields[i].key == key)
                return &r->fields[i];
    return NULL;
}

bool zpers_put(zpers_record *r, zpers_field field)
{
    if (!valid_record(r) || !valid_field(&field))
        return false;
    size_t i = 0;
    while (i < r->count && r->fields[i].key < field.key)
        ++i;
    if (i == r->count || r->fields[i].key != field.key) {
        if (r->count == ZPERS_FIELDS)
            return false;
        memmove(r->fields + i + 1, r->fields + i, (r->count - i) * sizeof field);
        ++r->count;
    }
    r->fields[i] = field;
    return true;
}

static size_t width(const zpers_field *f)
{
    return f->type == ZPERS_BYTES ? f->bytes.len : 8;
}

static void encode_value(uint8_t *p, const zpers_field *f)
{
    uint64_t bits;
    switch (f->type) {
    case ZPERS_I64: pack(p, (uint64_t)f->i64, 8); break;
    case ZPERS_U64: pack(p, f->u64, 8); break;
    case ZPERS_F64:
        memcpy(&bits, &f->f64, 8);
        pack(p, bits, 8);
        break;
    case ZPERS_BYTES: memcpy(p, f->bytes.data, f->bytes.len); break;
    }
}

size_t zpers_encode(const zpers_record *r, uint8_t *out, size_t capacity)
{
    if (!out || !valid_record(r))
        return 0;
    size_t size = 1;
    for (size_t i = 0; i < r->count; ++i)
        size += 6 + width(&r->fields[i]);
    if (size > capacity)
        return 0;
    *out++ = (uint8_t)r->count;
    for (size_t i = 0; i < r->count; ++i) {
        const zpers_field *f = &r->fields[i];
        pack(out, f->key, 4);
        out[4] = (uint8_t)f->type;
        out[5] = (uint8_t)width(f);
        encode_value(out + 6, f);
        out += 6 + width(f);
    }
    return size;
}

static bool decode_value(zpers_field *f, const uint8_t *p, size_t n)
{
    if (f->type == ZPERS_BYTES) {
        if (n > ZPERS_BYTES_MAX)
            return false;
        f->bytes.len = n;
        memcpy(f->bytes.data, p, n);
        return true;
    }
    if (n != 8)
        return false;
    uint64_t bits = unpack(p, 8);
    switch (f->type) {
    case ZPERS_I64: memcpy(&f->i64, &bits, 8); break;
    case ZPERS_U64: f->u64 = bits; break;
    case ZPERS_F64: memcpy(&f->f64, &bits, 8); break;
    default: return false;
    }
    return true;
}

bool zpers_decode(zpers_record *r, const uint8_t *data, size_t len)
{
    if (!r || !data || !len || len > ZPERS_PAYLOAD || data[0] > ZPERS_FIELDS)
        return false;
    zpers_record next = { .count = data[0] };
    size_t pos = 1;
    for (size_t i = 0; i < next.count; ++i) {
        if (len - pos < 6)
            return false;
        zpers_field *f = &next.fields[i];
        f->key = (uint32_t)unpack(data + pos, 4);
        f->type = (zpers_type)data[pos + 4];
        size_t n = data[pos + 5];
        pos += 6;
        if (n > len - pos || !decode_value(f, data + pos, n))
            return false;
        pos += n;
    }
    if (pos != len || !valid_record(&next))
        return false;
    *r = next;
    return true;
}

static bool valid_step(zpers_step step)
{
    return step.from_ver && step.from_ver < step.to_ver && step.apply;
}

bool zpers_register(zpers_migrator *m, zpers_step step)
{
    if (!m || m->count >= ZPERS_STEPS || !valid_step(step))
        return false;
    if (m->count && m->steps[m->count - 1].to_ver > step.from_ver)
        return false;
    m->steps[m->count++] = step;
    return true;
}

bool zpers_migrate(const zpers_migrator *m, zpers_record *r,
                   uint32_t from_ver, uint32_t to_ver)
{
    if (!m || m->count > ZPERS_STEPS || !from_ver || from_ver > to_ver || !valid_record(r))
        return false;
    zpers_record next = *r;
    for (size_t i = 0; i < m->count && from_ver < to_ver; ++i) {
        zpers_step step = m->steps[i];
        if (step.from_ver != from_ver)
            continue;
        if (!valid_step(step) || step.to_ver > to_ver)
            return false;
        if (!step.apply(&next) || !valid_record(&next))
            return false;
        from_ver = step.to_ver;
    }
    if (from_ver != to_ver)
        return false;
    *r = next;
    return true;
}

enum { SCHEMA = 4, GENERATION = 8, LENGTH = 16, HASH = 20, CRC = 28, BODY = 32 };

static void checksum(const uint8_t *bank, size_t len, uint8_t out[12])
{
    uint64_t hash = 14695981039346656037ULL;
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < BODY + len; ++i) {
        if (i >= HASH && i < BODY)
            continue;
        hash = (hash ^ bank[i]) * 1099511628211ULL;
        crc ^= bank[i];
        for (unsigned j = 0; j < 8; ++j)
            crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0u);
    }
    pack(out, hash, 8);
    pack(out + 8, ~crc, 4);
}

static bool read_bank(const uint8_t *bank, zpers_snapshot *out)
{
    if (memcmp(bank, "ZPS1", 4))
        return false;
    uint32_t len = (uint32_t)unpack(bank + LENGTH, 4);
    if (len > ZPERS_PAYLOAD)
        return false;
    uint8_t expected[12];
    checksum(bank, len, expected);
    if (memcmp(expected, bank + HASH, sizeof expected))
        return false;
    out->schema_version = (uint32_t)unpack(bank + SCHEMA, 4);
    out->generation = unpack(bank + GENERATION, 8);
    return out->generation && out->schema_version &&
           zpers_decode(&out->record, bank + BODY, len);
}

/* Return 2 when neither bank has a complete, valid snapshot. */
static unsigned newest(const zpers_slot *slot, zpers_snapshot *out)
{
    unsigned index = 2;
    for (unsigned i = 0; i < 2; ++i) {
        zpers_snapshot candidate;
        if (!read_bank(slot->bank[i], &candidate))
            continue;
        if (index == 2 || candidate.generation > out->generation) {
            *out = candidate;
            index = i;
        }
    }
    return index;
}

bool zpers_load(const zpers_slot *slot, zpers_snapshot *out)
{
    return slot && out && newest(slot, out) != 2;
}

bool zpers_commit(zpers_slot *slot, uint32_t version, const zpers_record *r,
                  zpers_write write, void *context)
{
    if (!slot || !version)
        return false;
    uint8_t image[ZPERS_BANK] = { 'Z', 'P', 'S', '1' };
    size_t len = zpers_encode(r, image + BODY, ZPERS_PAYLOAD);
    if (!len)
        return false;
    zpers_snapshot current = {0};
    unsigned active = newest(slot, &current);
    if (current.generation == UINT64_MAX || version < current.schema_version)
        return false;
    unsigned target = active == 0 ? 1 : 0;
    pack(image + SCHEMA, version, 4);
    pack(image + GENERATION, current.generation + 1, 8);
    pack(image + LENGTH, len, 4);
    checksum(image, len, image + HASH);

    /* Invalidate the old marker before reusing a bank. Publish it last. */
    const uint8_t invalid = 0;
    uint8_t *dest = slot->bank[target];
    if (write && !write(context, target, 0, &invalid, 1))
        return false;
    dest[0] = invalid;
    if (write && !write(context, target, 1, image + 1, BODY + len - 1))
        return false;
    memcpy(dest + 1, image + 1, BODY + len - 1);
    if (write && !write(context, target, 0, image, 1))
        return false;
    dest[0] = image[0];
    return true;
}
