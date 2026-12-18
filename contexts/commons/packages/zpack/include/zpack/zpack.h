/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZPACK_H
#define ZPACK_H

#include <stddef.h>
#include <stdint.h>

enum { ZPACK_MAX_DEPTH = 16, ZPACK_HEADER_SIZE = 16 };
enum zpack_wire_type {
    ZPACK_U64 = 1, ZPACK_I64, ZPACK_F64, ZPACK_BYTES, ZPACK_STR, ZPACK_NESTED
};

struct zpack_enc {
    uint8_t *data;
    size_t cap, len;
    bool strict;
};

struct zpack_dec {
    const uint8_t *data;
    size_t len;
    bool strict;
    unsigned depth;
};

struct zpack_field {
    uint16_t id;
    enum zpack_wire_type type;
    union {
        uint64_t u64;
        int64_t i64;
        double f64;
        struct { const uint8_t *data; size_t len; } bytes;
        struct zpack_dec nested;
    } value;
};

/* Caller sets encoder members. An unsuccessful append leaves len as it was. */
bool zpack_enc_u64(struct zpack_enc *e, uint16_t id, uint64_t v);
bool zpack_enc_i64(struct zpack_enc *e, uint16_t id, int64_t v);
bool zpack_enc_f64(struct zpack_enc *e, uint16_t id, double v);
bool zpack_enc_bytes(struct zpack_enc *e, uint16_t id, const void *data, size_t len);
bool zpack_enc_str(struct zpack_enc *e, uint16_t id, const char *data, size_t len);
bool zpack_enc_nested(struct zpack_enc *e, uint16_t id, const void *data, size_t len);

/* Peek reads the tag without moving the cursor. Next and skip, on success,
 * consume one complete field. len == 0 yields no field. Byte and nested
 * views point at the input. */
bool zpack_dec_peek(const struct zpack_dec *d, uint16_t *id, enum zpack_wire_type *type);
bool zpack_dec_next(struct zpack_dec *d, struct zpack_field *field);
bool zpack_dec_skip(struct zpack_dec *d);

/* Seal writes a 16-byte header plus payload->len bytes. Open accepts one
 * frame whose magic, length, digest and payload parse. */
bool zpack_seal_frame(const struct zpack_enc *payload, uint16_t version,
                      uint8_t *out, size_t cap, size_t *written);
bool zpack_open_frame(const uint8_t *frame, size_t len, bool strict,
                      uint16_t *version, struct zpack_dec *payload);

#endif
