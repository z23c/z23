/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include "zcontract/zcontract.h"
#include "zpersistence/zpersistence.h"

#include <string.h>

enum { ZVW_HEADER = 20 };

static void wr_u32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
}

static void wr_u64(uint8_t *p, uint64_t value)
{
    int i;
    for (i = 0; i < 8; ++i)
        p[i] = (uint8_t)(value >> (8 * i));
}

static uint32_t rd_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t rd_u64(const uint8_t *p)
{
    uint64_t value = 0;
    int i;
    for (i = 0; i < 8; ++i)
        value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static void put_d(uint8_t *p, double value)
{
    uint64_t bits = 0;
    memcpy(&bits, &value, sizeof bits);
    wr_u64(p, bits);
}

static double get_d(const uint8_t *p)
{
    uint64_t bits = rd_u64(p);
    double value = 0.0;
    memcpy(&value, &bits, sizeof value);
    return value;
}

static void store_d(uint8_t *p, const double *src, int count)
{
    int i;
    for (i = 0; i < count; ++i)
        put_d(p + (size_t)i * 8u, src[i]);
}

static void load_d(double *dst, const uint8_t *p, int count)
{
    int i;
    for (i = 0; i < count; ++i)
        dst[i] = get_d(p + (size_t)i * 8u);
}

static bool put_bytes(zpers_record *record, uint32_t key, const uint8_t *data, size_t n)
{
    zpers_field field;
    memset(&field, 0, sizeof field);
    field.key = key;
    field.type = ZPERS_BYTES;
    field.bytes.len = n;
    memcpy(field.bytes.data, data, n);
    return zpers_put(record, field);
}

static size_t pack_record(const struct zvw_vehicle *vehicle, uint8_t *out, size_t cap)
{
    zpers_record record = {0};
    uint8_t tires[64], brakes[64], rest[56];
    double tread[4], carcass[4], pad[4], rotor[4], damper[4], tail[3];
    zpers_field version;
    int i;
    for (i = 0; i < ZVW_WHEELS; ++i) {
        tread[i] = vehicle->wheel[i].tread;
        carcass[i] = vehicle->wheel[i].carcass;
        pad[i] = vehicle->wheel[i].pad;
        rotor[i] = vehicle->wheel[i].rotor_c;
        damper[i] = vehicle->wheel[i].damper;
    }
    tail[0] = vehicle->oil;
    tail[1] = vehicle->coolant_stress;
    tail[2] = vehicle->clutch;
    store_d(tires, tread, 4);
    store_d(tires + 32, carcass, 4);
    store_d(brakes, pad, 4);
    store_d(brakes + 32, rotor, 4);
    store_d(rest, damper, 4);
    store_d(rest + 32, tail, 3);
    memset(&version, 0, sizeof version);
    version.key = 1;
    version.type = ZPERS_U64;
    version.u64 = ZVW_VERSION;
    if (!zpers_put(&record, version) || !put_bytes(&record, 2, tires, sizeof tires))
        return 0;
    if (!put_bytes(&record, 3, brakes, sizeof brakes) || !put_bytes(&record, 4, rest, sizeof rest))
        return 0;
    return zpers_encode(&record, out, cap);
}

static bool take_bytes(const zpers_record *record, uint32_t key, uint8_t *dst, size_t n)
{
    const zpers_field *field = zpers_get(record, key);
    if (!field || field->type != ZPERS_BYTES || field->bytes.len != n)
        return false;
    memcpy(dst, field->bytes.data, n);
    return true;
}

static bool unpack_record(const uint8_t *payload, size_t n, struct zvw_vehicle *out)
{
    zpers_record record;
    const zpers_field *version;
    uint8_t tires[64], brakes[64], rest[56];
    double tread[4], carcass[4], pad[4], rotor[4], damper[4], tail[3];
    struct zvw_vehicle next;
    int i;
    if (!zpers_decode(&record, payload, n) || record.count != 4)
        return false;
    version = zpers_get(&record, 1);
    if (!version || version->type != ZPERS_U64 || version->u64 != ZVW_VERSION)
        return false;
    if (!take_bytes(&record, 2, tires, sizeof tires) || !take_bytes(&record, 3, brakes, sizeof brakes))
        return false;
    if (!take_bytes(&record, 4, rest, sizeof rest))
        return false;
    load_d(tread, tires, 4);
    load_d(carcass, tires + 32, 4);
    load_d(pad, brakes, 4);
    load_d(rotor, brakes + 32, 4);
    load_d(damper, rest, 4);
    load_d(tail, rest + 32, 3);
    memset(&next, 0, sizeof next);
    for (i = 0; i < ZVW_WHEELS; ++i) {
        next.wheel[i].tread = tread[i];
        next.wheel[i].carcass = carcass[i];
        next.wheel[i].pad = pad[i];
        next.wheel[i].rotor_c = rotor[i];
        next.wheel[i].damper = damper[i];
    }
    next.oil = tail[0];
    next.coolant_stress = tail[1];
    next.clutch = tail[2];
    if (!zvwi_vehicle_ok(&next))
        return false;
    *out = next;
    return true;
}

static bool checksum_ok(const uint8_t *data, size_t payload_len)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    if (zcontract_digest_update(&digest, data, 12) != ZCONTRACT_OK)
        return false;
    if (zcontract_digest_update(&digest, data + ZVW_HEADER, payload_len) != ZCONTRACT_OK)
        return false;
    return zcontract_digest_finish(&digest) == rd_u64(data + 12);
}

bool zvw_encode(const struct zvw_vehicle *vehicle, uint8_t *out, size_t capacity,
                size_t *out_len)
{
    uint8_t payload[ZPERS_PAYLOAD];
    uint8_t image[ZVW_BLOB_MAX];
    struct zcontract_digest digest;
    size_t n;
    if (!zvwi_vehicle_ok(vehicle) || !out || !out_len)
        return false;
    n = pack_record(vehicle, payload, sizeof payload);
    if (!n || ZVW_HEADER + n > capacity || ZVW_HEADER + n > sizeof image)
        return false;
    memset(image, 0, ZVW_HEADER);
    memcpy(image, "ZVW1", 4);
    wr_u32(image + 4, ZVW_VERSION);
    wr_u32(image + 8, (uint32_t)n);
    zcontract_digest_init(&digest);
    if (zcontract_digest_update(&digest, image, 12) != ZCONTRACT_OK)
        return false;
    if (zcontract_digest_update(&digest, payload, n) != ZCONTRACT_OK)
        return false;
    wr_u64(image + 12, zcontract_digest_finish(&digest));
    memcpy(image + ZVW_HEADER, payload, n);
    memcpy(out, image, ZVW_HEADER + n);
    *out_len = ZVW_HEADER + n;
    return true;
}

bool zvw_decode(struct zvw_vehicle *vehicle, const uint8_t *data, size_t len)
{
    struct zvw_vehicle next;
    uint32_t version;
    uint32_t payload_len;
    if (!vehicle || !data || len < ZVW_HEADER || memcmp(data, "ZVW1", 4) != 0)
        return false;
    version = rd_u32(data + 4);
    payload_len = rd_u32(data + 8);
    if (version != ZVW_VERSION || payload_len == 0 || payload_len > ZPERS_PAYLOAD)
        return false;
    if (len != ZVW_HEADER + (size_t)payload_len || !checksum_ok(data, payload_len))
        return false;
    if (!unpack_record(data + ZVW_HEADER, payload_len, &next))
        return false;
    *vehicle = next;
    return true;
}
