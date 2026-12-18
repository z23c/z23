/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmips_internal.h"

#include <math.h>
#include <string.h>

static int params_ok(const struct zmips_params *p)
{
    if (!p) return ZMIPS_ERR_NULL;
    if (p->filter != ZMIPS_FILTER_BOX &&
        p->filter != ZMIPS_FILTER_KAISER &&
        p->filter != ZMIPS_FILTER_LANCZOS3)
        return ZMIPS_ERR_RANGE;
    if (p->wrap != ZMIPS_WRAP_CLAMP && p->wrap != ZMIPS_WRAP_REPEAT)
        return ZMIPS_ERR_RANGE;
    if (p->space != ZMIPS_SPACE_LINEAR &&
        p->space != ZMIPS_SPACE_SRGB &&
        p->space != ZMIPS_SPACE_NORMAL &&
        p->space != ZMIPS_SPACE_CUTOUT)
        return ZMIPS_ERR_RANGE;
    return ZMIPS_OK;
}

static int bytes_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t aa, bb, ae, be;
    if (!a || !b || an == 0 || bn == 0) return 0;
    aa = (uintptr_t)a;
    bb = (uintptr_t)b;
    if (an > UINTPTR_MAX - aa || bn > UINTPTR_MAX - bb) return 1;
    ae = aa + an;
    be = bb + bn;
    return aa < be && bb < ae;
}

static int views_ok(const struct zmips_image *src, const struct zmips_image *dst)
{
    uint64_t sn = 0;
    uint64_t dn = 0;
    int rc;
    if (!src || !dst) return ZMIPS_ERR_NULL;
    if (!src->texels || !dst->texels) return ZMIPS_ERR_NULL;
    rc = zmips_image_bytes(src->width, src->height, src->format, &sn);
    if (rc) return rc;
    rc = zmips_image_bytes(dst->width, dst->height, dst->format, &dn);
    if (rc) return rc;
    if (src->format != dst->format) return ZMIPS_ERR_FORMAT;
    if (dst->width > src->width || dst->height > src->height)
        return ZMIPS_ERR_RANGE;
    if (bytes_overlap(src->texels, (size_t)sn, dst->texels, (size_t)dn))
        return ZMIPS_ERR_ALIAS;
    return ZMIPS_OK;
}

static void post_normal(float *px)
{
    double len = (double)px[0] * (double)px[0];
    len = fma((double)px[1], (double)px[1], len);
    len = fma((double)px[2], (double)px[2], len);
    len = sqrt(len);
    px[3] = zmips_toksvig_roughness(px[3], (float)len);
    (void)zmips_renormalize(&px[0], &px[1], &px[2]);
}

static void scale_alpha(float *tile, size_t n, float scale)
{
    size_t i;
    for (i = 0; i < n; i++) {
        float a = tile[i * 4u + 3u] * scale;
        if (a < 0.f) a = 0.f;
        if (a > 1.f) a = 1.f;
        tile[i * 4u + 3u] = a;
    }
}

static void commit(const struct zmips_image *src, struct zmips_image *dst,
                   const struct zmips_params *params, float *tile)
{
    size_t n = (size_t)dst->width * (size_t)dst->height;
    size_t i;
    if (params->space == ZMIPS_SPACE_NORMAL) {
        for (i = 0; i < n; i++) post_normal(tile + i * 4u);
    } else if (params->alpha_cutoff > 0.f) {
        float target = params->coverage_target;
        float scale;
        if (!(target >= 0.f))
            target = zmips_image_coverage(src, params->alpha_cutoff);
        scale = zmips_alpha_scale_at(tile + 3, n, 4u, params->alpha_cutoff,
                                     target);
        scale_alpha(tile, n, scale);
    }
    for (i = 0; i < n; i++)
        zmips_store4(dst, i, params->space, tile + i * 4u);
}

static double beta_of(float beta)
{
    double b = (double)beta;
    if (!(b > 0.0)) b = 6.0;
    if (b > 20.0) b = 20.0;
    return b;
}

int zmips_downsample(const struct zmips_image *src, struct zmips_image *dst,
                     const struct zmips_params *params,
                     void *scratch, size_t scratch_bytes)
{
    size_t need = 0;
    size_t horiz_n;
    float *horiz;
    float *tile;
    uint64_t sn = 0;
    uint64_t dn = 0;
    int rc = params_ok(params);
    if (rc) return rc;
    rc = views_ok(src, dst);
    if (rc) return rc;
    rc = zmips_scratch_bytes(src->width, src->height, dst->width, dst->height,
                             &need);
    if (rc) return rc;
    if (!scratch) return ZMIPS_ERR_NULL;
    if (scratch_bytes < need) return ZMIPS_ERR_SMALL;
    if (((uintptr_t)scratch % sizeof(float)) != 0) return ZMIPS_ERR_RANGE;
    rc = zmips_image_bytes(src->width, src->height, src->format, &sn);
    if (rc) return rc;
    rc = zmips_image_bytes(dst->width, dst->height, dst->format, &dn);
    if (rc) return rc;
    if (bytes_overlap(scratch, scratch_bytes, src->texels, (size_t)sn) ||
        bytes_overlap(scratch, scratch_bytes, dst->texels, (size_t)dn))
        return ZMIPS_ERR_ALIAS;
    horiz_n = (size_t)dst->width * (size_t)src->height * 4u;
    horiz = (float *)scratch;
    tile = horiz + horiz_n;
    zmips_reduce(src, params->space, params->filter, params->wrap,
                 beta_of(params->kaiser_beta), horiz, tile,
                 dst->width, dst->height);
    commit(src, dst, params, tile);
    return ZMIPS_OK;
}

static int chain_alias(const void *src, size_t sn, void *dest, size_t dn,
                       void *scratch, size_t scratch_bytes, size_t need)
{
    if (bytes_overlap(src, sn, dest, dn)) return ZMIPS_ERR_ALIAS;
    if (need && bytes_overlap(scratch, scratch_bytes, dest, dn))
        return ZMIPS_ERR_ALIAS;
    if (need && bytes_overlap(scratch, scratch_bytes, src, sn))
        return ZMIPS_ERR_ALIAS;
    return ZMIPS_OK;
}

static int chain_scratch(const struct zmips_layout *lay, void *scratch,
                         size_t scratch_bytes, size_t *need_out)
{
    size_t need = 0;
    int rc;
    *need_out = 0;
    if (lay->count < 2u) return ZMIPS_OK;
    rc = zmips_scratch_bytes(lay->level[0].width, lay->level[0].height,
                             lay->level[1].width, lay->level[1].height, &need);
    if (rc) return rc;
    if (!scratch) return ZMIPS_ERR_NULL;
    if (scratch_bytes < need) return ZMIPS_ERR_SMALL;
    *need_out = need;
    return ZMIPS_OK;
}

static void chain_target(struct zmips_image *base, struct zmips_params *step)
{
    if (step->space != ZMIPS_SPACE_CUTOUT) return;
    if (!(step->alpha_cutoff > 0.f)) return;
    if (step->coverage_target >= 0.f) return;
    step->coverage_target = zmips_image_coverage(base, step->alpha_cutoff);
}

int zmips_chain(const struct zmips_image *src, const struct zmips_params *params,
                void *dest, size_t dest_bytes, void *scratch, size_t scratch_bytes,
                struct zmips_layout *layout)
{
    struct zmips_layout lay;
    struct zmips_params step;
    struct zmips_image cur, nxt;
    uint8_t *base;
    size_t need = 0;
    uint32_t i;
    int rc;
    if (!src || !params || !dest || !layout) return ZMIPS_ERR_NULL;
    rc = params_ok(params);
    if (rc) return rc;
    if (!src->texels) return ZMIPS_ERR_NULL;
    rc = zmips_layout(src->width, src->height, src->format, &lay);
    if (rc) return rc;
    if (lay.total > dest_bytes) return ZMIPS_ERR_SMALL;
    rc = chain_scratch(&lay, scratch, scratch_bytes, &need);
    if (rc) return rc;
    rc = chain_alias(src->texels, (size_t)lay.level[0].nbytes,
                     dest, (size_t)lay.total, scratch, scratch_bytes, need);
    if (rc) return rc;
    base = (uint8_t *)dest;
    memcpy(base, src->texels, (size_t)lay.level[0].nbytes);
    step = *params;
    cur = *src;
    cur.texels = base;
    chain_target(&cur, &step);
    for (i = 1; i < lay.count; i++) {
        cur.width = lay.level[i - 1u].width;
        cur.height = lay.level[i - 1u].height;
        cur.format = src->format;
        cur.texels = base + (size_t)lay.level[i - 1u].offset;
        nxt.width = lay.level[i].width;
        nxt.height = lay.level[i].height;
        nxt.format = src->format;
        nxt.texels = base + (size_t)lay.level[i].offset;
        rc = zmips_downsample(&cur, &nxt, &step, scratch, scratch_bytes);
        if (rc) return rc;
    }
    *layout = lay;
    return ZMIPS_OK;
}
