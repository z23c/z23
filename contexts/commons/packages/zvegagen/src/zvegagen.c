/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvegagen_internal.h"

#include <stdint.h>
#include <string.h>

struct zvg_job {
    const struct zvg_request *req;
    struct zvg_instance *out;
    uint32_t cap;
    struct zvg_report *report;
    struct zvg_cover cover;
    float cos_lim[ZVG_SPECIES_MAX];
};

static void zvg_zero_report(struct zvg_report *report)
{
    memset(report, 0, sizeof *report);
}

static int zvg_empty(const struct zvg_request *req, struct zvg_report *report)
{
    report->digest = zvg_digest(req->seed, NULL, 0u, report);
    return ZVG_OK;
}

static int zvg_overlap(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t pa, pb, ea, eb;
    if (!a || !b || na == 0u || nb == 0u) return 0;
    pa = (uintptr_t)a;
    pb = (uintptr_t)b;
    if (na > SIZE_MAX - pa || nb > SIZE_MAX - pb) return 1;
    ea = pa + na;
    eb = pb + nb;
    return pa < eb && pb < ea;
}

struct zvg_span {
    const void *ptr;
    size_t bytes;
};

static int zvg_alias(const struct zvg_request *req, const struct zvg_instance *out,
                     uint32_t cap, const struct zvg_report *report,
                     const struct zvg_cover *cover)
{
    const struct zvg_tile *t = &req->tile;
    uint64_t samples = (uint64_t)t->width * t->depth;
    if (samples > SIZE_MAX / sizeof(float)) return ZVG_ERR_OVERFLOW;
    size_t bytes = (size_t)samples * sizeof(float);
    /* Grid and output counts are bounded by zvg_cover_make when active. */
    const struct zvg_span writes[] = {
        {report, sizeof *report},
        {out, (size_t)cap * sizeof *out},
        {req->grid.head, (size_t)cover->buckets * sizeof *req->grid.head},
        {req->grid.next, cap ? (size_t)req->grid.slot_cap * sizeof *req->grid.next : 0u}
    };
    const struct zvg_span reads[] = {
        {req, sizeof *req},
        {req->species, req->species_count * sizeof *req->species},
        {t->height, bytes}, {t->normal_y, bytes}, {t->moisture, bytes},
        {t->biome, (size_t)samples * sizeof *t->biome}
    };
    for (size_t i = 0; i < sizeof writes / sizeof writes[0]; i++) {
        const struct zvg_span w = writes[i];
        for (size_t j = 0; j < sizeof reads / sizeof reads[0]; j++)
            if (zvg_overlap(w.ptr, w.bytes, reads[j].ptr, reads[j].bytes))
                return ZVG_ERR_ALIAS;
        for (size_t j = 0; j < i; j++)
            if (zvg_overlap(w.ptr, w.bytes, writes[j].ptr, writes[j].bytes))
                return ZVG_ERR_ALIAS;
    }
    return ZVG_OK;
}

static int zvg_ptrs(const struct zvg_request *req, const struct zvg_instance *out,
                    uint32_t cap)
{
    if (req->species_count > ZVG_SPECIES_MAX) return ZVG_ERR_RANGE;
    if (!req->species) return ZVG_ERR_NULL;
    if (cap == 0u) return ZVG_OK;
    if (!out || !req->grid.head || !req->grid.next) return ZVG_ERR_NULL;
    return ZVG_OK;
}

static int zvg_less(const struct zvg_species *sp, uint8_t a, uint8_t b)
{
    if (sp[a].clearance > sp[b].clearance) return 1;
    if (sp[a].clearance < sp[b].clearance) return 0;
    return a < b;
}

static void zvg_order(const struct zvg_species *sp, uint32_t n, uint8_t *order)
{
    uint32_t i;
    for (i = 0; i < n; i++) order[i] = (uint8_t)i;
    for (i = 1; i < n; i++) {
        uint8_t key = order[i];
        uint32_t j = i;
        while (j > 0u && zvg_less(sp, key, order[j - 1u])) {
            order[j] = order[j - 1u];
            j--;
        }
        order[j] = key;
    }
}

static void zvg_emit(struct zvg_instance *o, const struct zvg_species *sp,
                     uint32_t si, float x, float y, float z,
                     const uint64_t draw[4])
{
    float span = zvg_add(sp->scale_max, -sp->scale_min);
    o->x = x;
    o->y = y;
    o->z = z;
    o->scale = zvg_add(sp->scale_min, zvg_mul(zvg_unit(draw[1]), span));
    o->yaw = zvg_mul(zvg_add(zvg_unit(draw[2]), -0.5f), zvg_mul(2.f, sp->yaw_amp));
    o->tilt = zvg_mul(zvg_unit(draw[3]), sp->tilt_amp);
    o->stiffness = sp->stiffness;
    o->gust_phase = zvg_phase(x, z);
    o->lod_fade = sp->lod_fade;
    o->species = (uint16_t)si;
    o->kind = sp->kind;
    o->pad = 0;
}

static void zvg_consider(struct zvg_job *job, uint32_t si, uint32_t ix, uint32_t iz)
{
    const struct zvg_request *req = job->req;
    const struct zvg_tile *t = &req->tile;
    const struct zvg_species *sp = &req->species[si];
    uint32_t at = iz * t->width + ix;
    uint32_t placed = job->report->count;
    uint64_t draw[4];
    float x, z;
    zvg_draws(req->seed, ix, iz, si, draw);
    if (!zvg_accept(sp, job->cos_lim[si], t->sea_level, t->height[at],
                    t->normal_y[at], t->moisture[at], t->biome[at], draw[0]))
        return;
    x = zvg_add(t->origin_x, zvg_mul((float)ix + 0.5f, t->spacing));
    z = zvg_add(t->origin_z, zvg_mul((float)iz + 0.5f, t->spacing));
    if (zvg_blocked(req, &job->cover, job->out, placed, si, x, z)) return;
    zvg_emit(&job->out[placed], sp, si, x, t->height[at], z, draw);
    zvg_insert(&req->grid, &job->cover, placed, x, z);
    job->report->by_species[si]++;
    job->report->by_kind[sp->kind]++;
    job->report->count = placed + 1u;
}

static void zvg_pass(struct zvg_job *job, uint32_t si)
{
    uint32_t iz, ix;
    for (iz = 0; iz < job->req->tile.depth; iz++) {
        for (ix = 0; ix < job->req->tile.width; ix++) {
            if (job->report->count >= job->cap) return;
            zvg_consider(job, si, ix, iz);
        }
    }
}

static void zvg_run(struct zvg_job *job)
{
    uint8_t order[ZVG_SPECIES_MAX];
    uint32_t k, n = job->req->species_count;
    zvg_order(job->req->species, n, order);
    for (k = 0; k < n; k++)
        job->cos_lim[order[k]] = zvg_cos_lim(job->req->species[order[k]].slope_max_deg);
    for (k = 0; k < n; k++) {
        if (job->report->count >= job->cap) return;
        zvg_pass(job, order[k]);
    }
}

static int zvg_ready(const struct zvg_request *req, struct zvg_instance *out,
                     uint32_t cap, struct zvg_report *report, struct zvg_job *job)
{
    uint32_t n = 0;
    int st;
    if (req->species_count == 0u)
        return zvg_alias(req, out, 0u, report, &job->cover);
    st = zvg_ptrs(req, out, cap);
    if (st) return st;
    st = zvg_species_all(req->species, req->species_count);
    if (st) return st;
    st = zvg_tile_shape(&req->tile, &n);
    if (st) return st;
    if (cap > 0u) {
        st = zvg_cover_make(req, cap, &job->cover);
        if (st) return st;
    }
    st = zvg_alias(req, out, cap, report, &job->cover);
    if (st) return st;
    return zvg_tile_values(&req->tile, n);
}

int zvg_scatter(const struct zvg_request *req, struct zvg_instance *out,
                uint32_t cap, struct zvg_report *report)
{
    struct zvg_job job;
    int st;
    if (!req || !report) return ZVG_ERR_NULL;
    memset(&job, 0, sizeof job);
    st = zvg_ready(req, out, cap, report, &job);
    if (st) return st;
    zvg_zero_report(report);
    if (cap == 0u || req->species_count == 0u) return zvg_empty(req, report);
    job.req = req;
    job.out = out;
    job.cap = cap;
    job.report = report;
    zvg_grid_reset(&req->grid, job.cover.buckets);
    zvg_run(&job);
    report->digest = zvg_digest(req->seed, out, report->count, report);
    return ZVG_OK;
}
