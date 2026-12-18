/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcontainer_internal.h"

#include <string.h>

enum {
    STATE_INTEGERS = 32, STATE_REALS = 48, ITEM_BYTES = 20,
    ITEMS_PER_FIELD = ZPERS_BYTES_MAX / ITEM_BYTES,
    BAG_FIELDS = (ZCTR_SLOTS + ITEMS_PER_FIELD - 1) / ITEMS_PER_FIELD
};
static_assert(STATE_INTEGERS <= (int)ZPERS_BYTES_MAX && STATE_REALS <= (int)ZPERS_BYTES_MAX);
static_assert(BAG_FIELDS <= (int)ZPERS_FIELDS);

static zpers_field byte_field(uint32_t key, size_t len)
{
    return (zpers_field){ .key = key, .type = ZPERS_BYTES, .bytes.len = len };
}

static const uint8_t *read_bytes(const zpers_record *record, uint32_t key, size_t len)
{
    const zpers_field *f = zpers_get(record, key);
    if (f == NULL || f->type != ZPERS_BYTES || f->bytes.len != len) return NULL;
    return f->bytes.data;
}

static zpers_record state_record(const zctr_container *c)
{
    zpers_field integers = byte_field(1, STATE_INTEGERS);
    zpers_field reals = byte_field(2, STATE_REALS);
    uint8_t *m = integers.bytes.data;
    uint8_t *r = reals.bytes.data;
    zctr_put_u64(m, c->handle);
    zctr_put_u32(m + 8, c->world_id);
    zctr_put_u32(m + 12, c->key_id);
    zctr_put_u32(m + 16, c->fails);
    zctr_put_u32(m + 20, c->max_slots);
    zctr_put_u32(m + 24, (uint32_t)c->kind);
    zctr_put_u32(m + 28, (uint32_t)c->lock);
    zctr_put_u64(r, zctr_bits(c->open_u));
    zctr_put_u64(r + 8, zctr_bits(c->target_u));
    zctr_put_u64(r + 16, zctr_bits(c->temp_c));
    zctr_put_u64(r + 24, zctr_bits(c->setpoint_c));
    zctr_put_u64(r + 32, zctr_bits(c->max_mass_kg));
    zctr_put_u64(r + 40, zctr_bits(c->max_volume_l));
    return (zpers_record){ .count = 2, .fields = {integers, reals} };
}

static size_t items_in_field(size_t first)
{
    size_t remaining = ZCTR_SLOTS - first;
    return remaining < ITEMS_PER_FIELD ? remaining : ITEMS_PER_FIELD;
}

static zpers_record bag_record(const zctr_container *c)
{
    zpers_record record = { .count = BAG_FIELDS };
    for (size_t i = 0; i < BAG_FIELDS; ++i) {
        size_t first = i * ITEMS_PER_FIELD;
        size_t n = items_in_field(first);
        zpers_field field = byte_field((uint32_t)i + 1, n * ITEM_BYTES);
        for (size_t j = 0; j < n; ++j) {
            const zinv_slot *slot = &c->bag.slots[first + j];
            uint8_t *p = field.bytes.data + j * ITEM_BYTES;
            zctr_put_u32(p, slot->item_id);
            zctr_put_u32(p + 4, slot->qty);
            zctr_put_u32(p + 8, slot->max_stack);
            zctr_put_u64(p + 12, zctr_bits(c->fresh[first + j]));
        }
        record.fields[i] = field;
    }
    return record;
}

static bool valid_handle(const zctr_container *c, size_t index)
{
    if (c->handle == 0) return !c->in_use;
    struct zcontract_parts parts = zcontract_handle_unpack(c->handle);
    return zcontract_handle_is_valid(c->handle) &&
           parts.type_tag == ZCTR_TAG && parts.index == index;
}

static bool valid_lock(const zctr_container *c)
{
    if (c->lock == ZCTR_UNLOCKED) return c->fails == 0;
    if (c->key_id == 0 || c->open_u != 0.0 || c->target_u != 0.0) return false;
    if (c->lock == ZCTR_LOCKED) return c->fails < ZCTR_JAM_FAILURES;
    return c->lock == ZCTR_JAMMED && c->fails == ZCTR_JAM_FAILURES;
}

static bool valid_live_state(const zctr_container *c)
{
    return zctr_profile(c->kind) != NULL && valid_lock(c) &&
           c->max_slots > 0 && c->max_slots <= ZCTR_SLOTS &&
           zctr_unit(c->open_u) && (c->target_u == 0.0 || c->target_u == 1.0) &&
           zctr_finite(c->temp_c) && zctr_finite(c->setpoint_c) &&
           (c->kind == ZCTR_FRIDGE || c->setpoint_c == 0.0) &&
           zctr_finite(c->max_mass_kg) && c->max_mass_kg > 0.0 &&
           zctr_finite(c->max_volume_l) && c->max_volume_l > 0.0;
}

static bool decode_state(zctr_container *c, const zpers_record *r, size_t index)
{
    const uint8_t *integers = read_bytes(r, 1, STATE_INTEGERS);
    const uint8_t *reals = read_bytes(r, 2, STATE_REALS);
    if (r->count != 2 || integers == NULL || reals == NULL) return false;
    c->handle = zctr_get_u64(integers);
    c->world_id = zctr_get_u32(integers + 8);
    c->in_use = c->world_id != 0;
    if (!valid_handle(c, index)) return false;
    if (!c->in_use) {
        const uint8_t zeros[STATE_REALS] = {0};
        return memcmp(integers + 8, zeros, STATE_INTEGERS - 8) == 0 &&
               memcmp(reals, zeros, STATE_REALS) == 0;
    }
    c->key_id = zctr_get_u32(integers + 12);
    c->fails = zctr_get_u32(integers + 16);
    c->max_slots = zctr_get_u32(integers + 20);
    c->kind = (enum zctr_kind)zctr_get_u32(integers + 24);
    c->lock = (enum zctr_lock)zctr_get_u32(integers + 28);
    c->open_u = zctr_unbits(zctr_get_u64(reals));
    c->target_u = zctr_unbits(zctr_get_u64(reals + 8));
    c->temp_c = zctr_unbits(zctr_get_u64(reals + 16));
    c->setpoint_c = zctr_unbits(zctr_get_u64(reals + 24));
    c->max_mass_kg = zctr_unbits(zctr_get_u64(reals + 32));
    c->max_volume_l = zctr_unbits(zctr_get_u64(reals + 40));
    c->bag.capacity = c->max_slots;
    return valid_live_state(c);
}

static bool decode_item(const zctr_registry *reg, zctr_container *c,
                        size_t index, const uint8_t *p)
{
    zinv_slot item = {zctr_get_u32(p), zctr_get_u32(p + 4), zctr_get_u32(p + 8)};
    double fresh = zctr_unbits(zctr_get_u64(p + 12));
    if (item.qty == 0)
        return item.item_id == 0 && item.max_stack == 0 && fresh == 1.0;
    if (index >= c->max_slots || item.qty > item.max_stack ||
        zctr_type(reg, item.item_id) == NULL || !zctr_unit(fresh))
        return false;
    c->bag.slots[index] = item;
    c->fresh[index] = fresh;
    return true;
}

static bool decode_bag(const zctr_registry *reg, zctr_container *c, const zpers_record *r)
{
    if (r->count != BAG_FIELDS) return false;
    for (size_t i = 0; i < BAG_FIELDS; ++i) {
        size_t first = i * ITEMS_PER_FIELD;
        size_t n = items_in_field(first);
        const uint8_t *p = read_bytes(r, (uint32_t)i + 1, n * ITEM_BYTES);
        if (p == NULL) return false;
        for (size_t j = 0; j < n; ++j)
            if (!decode_item(reg, c, first + j, p + j * ITEM_BYTES)) return false;
    }
    return zctr_bag_mass(reg, &c->bag) <= c->max_mass_kg + ZCTR_MASS_SLACK_KG &&
           zctr_bag_volume(reg, &c->bag) <= c->max_volume_l + ZCTR_VOLUME_SLACK_L;
}

static bool fold_record(struct zcontract_digest *digest, const zpers_record *record)
{
    uint8_t bytes[ZPERS_PAYLOAD];
    size_t n = zpers_encode(record, bytes, sizeof bytes);
    return n != 0 && zcontract_digest_update(digest, bytes, n) == ZCONTRACT_OK;
}

static bool digest_registry(const zctr_registry *reg, uint64_t *out)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    zctr_digest_u64(&digest, ZCTR_TAG);
    zctr_digest_u64(&digest, ZCTR_SAVE_VERSION);
    zctr_digest_u64(&digest, zctr_bits(reg->ambient_c));
    for (size_t i = 0; i < ZCTR_LIMIT; ++i) {
        zpers_record state = state_record(&reg->containers[i]);
        zpers_record bag = bag_record(&reg->containers[i]);
        if (!fold_record(&digest, &state) || !fold_record(&digest, &bag)) return false;
    }
    *out = zcontract_digest_finish(&digest);
    return true;
}

uint64_t zctr_digest(const zctr_registry *reg)
{
    uint64_t digest;
    return reg != NULL && digest_registry(reg, &digest) ? digest : 0;
}

enum zcontract_err zctr_save(const zctr_registry *reg, zpers_slot *slots, size_t count,
                            zpers_write write, void *context)
{
    if (zctr_gate(reg) != ZCONTRACT_OK || slots == NULL || count != ZCTR_SAVE_SLOTS)
        return ZCONTRACT_INVALID_ARG;
    uint64_t digest;
    if (!digest_registry(reg, &digest)) return ZCONTRACT_CORRUPT;
    for (size_t i = 0; i < ZCTR_LIMIT; ++i) {
        zpers_record state = state_record(&reg->containers[i]);
        zpers_record bag = bag_record(&reg->containers[i]);
        if (!zpers_commit(&slots[1 + 2 * i], ZCTR_SAVE_VERSION, &state, write, context) ||
            !zpers_commit(&slots[2 + 2 * i], ZCTR_SAVE_VERSION, &bag, write, context))
            return ZCONTRACT_DEVICE_LOST;
    }
    zpers_record header = {
        .count = 2,
        .fields = {
            { .key = 1, .type = ZPERS_F64, .f64 = reg->ambient_c },
            { .key = 2, .type = ZPERS_U64, .u64 = digest }
        }
    };
    return zpers_commit(&slots[0], ZCTR_SAVE_VERSION, &header, write, context)
           ? ZCONTRACT_OK : ZCONTRACT_DEVICE_LOST;
}

static bool load_snapshot(const zpers_slot *slot, zpers_snapshot *snapshot)
{
    return zpers_load(slot, snapshot) && snapshot->schema_version == ZCTR_SAVE_VERSION;
}

static bool empty_image(const zpers_slot *slots)
{
    const zpers_slot blank = {0};
    for (size_t i = 0; i < ZCTR_SAVE_SLOTS; ++i)
        if (memcmp(&blank, &slots[i], sizeof blank) != 0) return false;
    return true;
}

static bool load_container(zctr_registry *next, const zpers_slot *slots, size_t index)
{
    zpers_snapshot snapshot;
    zctr_container c = {0};
    zctr_vacate(&c);
    if (!load_snapshot(&slots[1 + 2 * index], &snapshot) ||
        !decode_state(&c, &snapshot.record, index) ||
        zctr_find(next, c.world_id) != 0 ||
        !load_snapshot(&slots[2 + 2 * index], &snapshot) ||
        !decode_bag(next, &c, &snapshot.record))
        return false;
    next->containers[index] = c;
    return true;
}

static bool decode_header(const zpers_snapshot *header, double *ambient_c, uint64_t *digest)
{
    if (header->schema_version != ZCTR_SAVE_VERSION || header->record.count != 2)
        return false;
    const zpers_field *ambient = zpers_get(&header->record, 1);
    const zpers_field *checksum = zpers_get(&header->record, 2);
    if (ambient == NULL || ambient->type != ZPERS_F64 ||
        checksum == NULL || checksum->type != ZPERS_U64)
        return false;
    *ambient_c = ambient->f64;
    *digest = checksum->u64;
    return true;
}

enum zcontract_err zctr_load(zctr_registry *reg, const zpers_slot *slots, size_t count)
{
    if (zctr_gate(reg) != ZCONTRACT_OK || slots == NULL || count != ZCTR_SAVE_SLOTS)
        return ZCONTRACT_INVALID_ARG;
    zpers_snapshot header;
    if (!zpers_load(&slots[0], &header))
        return empty_image(slots) ? ZCONTRACT_NOT_FOUND : ZCONTRACT_CORRUPT;
    double ambient_c;
    uint64_t digest;
    if (!decode_header(&header, &ambient_c, &digest))
        return ZCONTRACT_CORRUPT;

    zctr_registry next;
    if (zctr_init(&next, reg->types, reg->type_count, ambient_c) != ZCONTRACT_OK)
        return ZCONTRACT_CORRUPT;
    for (size_t i = 0; i < ZCTR_LIMIT; ++i)
        if (!load_container(&next, slots, i)) return ZCONTRACT_CORRUPT;
    uint64_t actual;
    if (!digest_registry(&next, &actual) || actual != digest) return ZCONTRACT_CORRUPT;
    *reg = next;
    return ZCONTRACT_OK;
}
