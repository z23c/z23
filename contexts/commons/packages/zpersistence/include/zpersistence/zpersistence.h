/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZPERSISTENCE_H
#define ZPERSISTENCE_H

#include <stddef.h>
#include <stdint.h>

enum {
    ZPERS_FIELDS = 16, ZPERS_BYTES_MAX = 64, ZPERS_STEPS = 16,
    ZPERS_PAYLOAD = 1 + ZPERS_FIELDS * (6 + ZPERS_BYTES_MAX),
    ZPERS_BANK = 32 + ZPERS_PAYLOAD
};

typedef enum { ZPERS_I64 = 1, ZPERS_U64, ZPERS_F64, ZPERS_BYTES } zpers_type;
typedef struct {
    uint32_t key;
    zpers_type type;
    union {
        int64_t i64;
        uint64_t u64;
        double f64;
        struct { size_t len; uint8_t data[ZPERS_BYTES_MAX]; } bytes;
    };
} zpers_field;

typedef struct {
    size_t count;
    zpers_field fields[ZPERS_FIELDS];
} zpers_record;

/* Start with zeroed objects. Put inserts in key order or replaces a value. */
bool zpers_put(zpers_record *record, zpers_field field);
const zpers_field *zpers_get(const zpers_record *record, uint32_t key);
/* A length of zero reports that encoding did not complete. The record and the destination buffer stay disjoint. */
size_t zpers_encode(const zpers_record *record, uint8_t *out, size_t capacity);
bool zpers_decode(zpers_record *record, const uint8_t *data, size_t len);

typedef bool (*zpers_upgrade)(zpers_record *);
typedef struct {
    uint32_t from_ver, to_ver;
    zpers_upgrade apply;
} zpers_step;
typedef struct {
    size_t count;
    zpers_step steps[ZPERS_STEPS];
} zpers_migrator;

bool zpers_register(zpers_migrator *pipeline, zpers_step step);
bool zpers_migrate(const zpers_migrator *pipeline, zpers_record *record,
                   uint32_t from_ver, uint32_t to_ver);

typedef struct { uint8_t bank[2][ZPERS_BANK]; } zpers_slot;
typedef struct {
    uint32_t schema_version;
    uint64_t generation;
    zpers_record record;
} zpers_snapshot;

/* Optional synchronous backend. Persist the entire range in order before
   returning true. A failed write requires reloading the backing image. */
typedef bool (*zpers_write)(void *context, unsigned bank, size_t offset,
                            const uint8_t *data, size_t length);
bool zpers_commit(zpers_slot *slot, uint32_t version, const zpers_record *record,
                  zpers_write write, void *context);
bool zpers_load(const zpers_slot *slot, zpers_snapshot *out);

#endif
