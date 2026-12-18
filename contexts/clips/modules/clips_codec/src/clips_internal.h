/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: helpers shared by the Clips codec sources. Not a public API. */

#ifndef ZCL_CLIPS_CODEC_INTERNAL_H
#define ZCL_CLIPS_CODEC_INTERNAL_H

#include "clips_codec/clips_codec.h"
#include "codec/cursor.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Subtract addresses instead of adding lengths: even SIZE_MAX cannot wrap
 * an end address into a false non-overlap on the native address space. */
static inline bool clips_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;

    if (an == 0 || bn == 0)
        return false;
    return x <= y ? y - x < an : x - y < bn;
}

static inline bool clips_decode_buffers(const uint8_t *in, size_t len,
                                         const void *out, size_t size)
{
    return in && out && !clips_overlap(in, len, out, size);
}

static inline bool clips_encode_buffers(const void *in, size_t size,
                                         uint8_t *out, size_t cap, size_t *written)
{
    if (!in || !out || !written)
        return false;
    return !clips_overlap(in, size, out, cap) &&
           !clips_overlap(in, size, written, sizeof(*written)) &&
           !clips_overlap(out, cap, written, sizeof(*written));
}

/* Length-prefixed fields: the read refuses a length above max before any
 * copy and reports truncation as CLIPS_ERR_BODY. */
enum clips_error clips_rd_lenbytes(struct zcl_codec_reader *r, uint8_t max,
                                   uint8_t *buf, uint8_t *len);
enum clips_error clips_rd_len16bytes(struct zcl_codec_reader *r, uint16_t max,
                                     uint8_t *buf, uint16_t *len);
enum clips_error clips_wr_lenbytes(struct zcl_codec_writer *w, uint8_t max,
                                   const uint8_t *buf, uint8_t len);
enum clips_error clips_wr_len16bytes(struct zcl_codec_writer *w, uint16_t max,
                                     const uint8_t *buf, uint16_t len);

enum clips_error clips_rd_textbytes(struct zcl_codec_reader *r, uint8_t max,
                                   uint8_t *buf, uint8_t *len);
enum clips_error clips_rd_text16bytes(struct zcl_codec_reader *r, uint16_t max,
                                     uint8_t *buf, uint16_t *len);
bool clips_text_wellformed(const uint8_t *s, size_t n);
bool clips_tag_valid(const uint8_t *t, size_t n);

enum clips_error clips_social_read(uint8_t kind, struct zcl_codec_reader *r,
                                   struct clips_body *out);
enum clips_error clips_social_write(const struct clips_body *in,
                                    struct zcl_codec_writer *w);

#endif /* ZCL_CLIPS_CODEC_INTERNAL_H */
