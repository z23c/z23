/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSC_INTERNAL_H
#define ZSC_INTERNAL_H

#include <zshadowcache/zshadowcache.h>

typedef struct {
    int64_t x0, y0, x1, y1;
} zsc_rect;

static inline zsc_rect zsc_window(zvsm_origin o, uint32_t side)
{
    return (zsc_rect){o.x, o.y, (int64_t)o.x + side, (int64_t)o.y + side};
}

static inline uint32_t zsc_wrap(int64_t x, uint32_t side)
{
    return (uint32_t)x & (side - 1);
}

static inline uint32_t zsc_bit(int64_t x, uint32_t side)
{
    return UINT32_C(1) << zsc_wrap(x, side);
}

static inline double zsc_page_width(const zsc_cache *c, uint32_t level)
{
    return c->cascades[level].texel * c->config.page_texels;
}

uint32_t zsc_mark(zsc_cache *c, uint32_t level, zsc_rect rect, uint32_t layers);
uint32_t zsc_route_proxies(zsc_cache *c);

#endif
