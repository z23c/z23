/* Shared byte helpers for zimage codecs. Not a public header. */
#ifndef ZIMG_INTERNAL_H
#define ZIMG_INTERNAL_H

#include "zimage/zimage.h"

int zimg_span(uint32_t w, uint32_t h, uint32_t ch, size_t *npx, size_t *nbytes);
int zimg_wu8(uint8_t *o, size_t cap, size_t *p, uint8_t v);
int zimg_wbytes(uint8_t *o, size_t cap, size_t *p, const uint8_t *s, size_t n);
void zimg_put_be32(uint8_t *p, uint32_t v);
uint32_t zimg_get_be32(const uint8_t *p);
void zimg_put_le16(uint8_t *p, uint16_t v);
uint16_t zimg_get_le16(const uint8_t *p);
void zimg_put_le32(uint8_t *p, uint32_t v);
uint32_t zimg_get_le32(const uint8_t *p);

#endif
