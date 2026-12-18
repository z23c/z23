/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmp_internal.h"

static size_t mul_sat(size_t a, size_t b)
{
    if (a != 0u && b > SIZE_MAX / a) return 0;
    return a * b;
}

static size_t add_sat(size_t a, size_t b)
{
    if (a > SIZE_MAX - b) return 0;
    return a + b;
}

size_t zmp_pack_bound(uint32_t vertices, uint32_t indices)
{
    size_t vbytes = mul_sat((size_t)vertices, (size_t)ZMP_VERTEX_BYTES);
    size_t ibytes = mul_sat((size_t)indices, 5u);
    size_t body;
    if (vertices != 0u && vbytes == 0u) return 0;
    if (indices != 0u && ibytes == 0u) return 0;
    body = add_sat((size_t)ZMP_HEADER_BYTES, vbytes);
    if (body == 0u) return 0;
    return add_sat(body, ibytes);
}

static int screen_index(uint32_t index, uint32_t verts, uint32_t *high)
{
    int64_t gap;
    uint32_t got = 0;
    uint32_t next = 0;
    int rc;
    if (index >= verts) return ZMP_ERR_RANGE;
    gap = (int64_t)index - (int64_t)(*high);
    if (gap > (int64_t)INT32_MAX || gap < (int64_t)INT32_MIN) return ZMP_ERR_RANGE;
    rc = zmp_step(*high, (int32_t)gap, &got, &next);
    if (rc != ZMP_OK) return rc;
    *high = next;
    return ZMP_OK;
}

static int screen_mesh(const struct zmp_aabb *box, const struct zmp_vec3 *pos,
                      const struct zmp_vec3 *nrm, uint32_t vertices,
                      const uint32_t *idx, uint32_t indices)
{
    uint32_t i;
    uint32_t high = 0;
    for (i = 0; i < vertices; i++) {
        struct zmp_qpos qp;
        struct zmp_qnorm qn;
        int rc = zmp_pos_encode(box, pos[i].x, pos[i].y, pos[i].z, &qp);
        if (rc != ZMP_OK) return rc;
        rc = zmp_norm_encode(nrm[i].x, nrm[i].y, nrm[i].z, &qn);
        if (rc != ZMP_OK) return rc;
    }
    for (i = 0; i < indices; i++) {
        int rc = screen_index(idx[i], vertices, &high);
        if (rc != ZMP_OK) return rc;
    }
    return ZMP_OK;
}

static int pack_alias(const struct zmp_aabb *box, const struct zmp_vec3 *pos,
                      const struct zmp_vec3 *nrm, uint32_t vertices,
                      const uint32_t *idx, uint32_t indices,
                      const void *dst, size_t cap)
{
    size_t pos_n = (size_t)vertices * sizeof *pos;
    size_t nrm_n = (size_t)vertices * sizeof *nrm;
    size_t idx_n = (size_t)indices * sizeof *idx;
    if (zmp_ranges_overlap(dst, cap, box, sizeof *box)) return 1;
    if (zmp_ranges_overlap(dst, cap, pos, pos_n)) return 1;
    if (zmp_ranges_overlap(dst, cap, nrm, nrm_n)) return 1;
    if (zmp_ranges_overlap(dst, cap, idx, idx_n)) return 1;
    return 0;
}

static int write_box(struct zmp_writer *w, const struct zmp_aabb *box)
{
    int rc = zmp_write_f32(w, box->min_x);
    if (rc != ZMP_OK) return rc;
    rc = zmp_write_f32(w, box->min_y);
    if (rc != ZMP_OK) return rc;
    rc = zmp_write_f32(w, box->min_z);
    if (rc != ZMP_OK) return rc;
    rc = zmp_write_f32(w, box->max_x);
    if (rc != ZMP_OK) return rc;
    rc = zmp_write_f32(w, box->max_y);
    if (rc != ZMP_OK) return rc;
    return zmp_write_f32(w, box->max_z);
}

static int write_verts(struct zmp_writer *w, const struct zmp_aabb *box,
                       const struct zmp_vec3 *pos, const struct zmp_vec3 *nrm,
                       uint32_t vertices)
{
    uint32_t i;
    for (i = 0; i < vertices; i++) {
        struct zmp_qpos qp;
        struct zmp_qnorm qn;
        int rc = zmp_pos_encode(box, pos[i].x, pos[i].y, pos[i].z, &qp);
        if (rc != ZMP_OK) return rc;
        rc = zmp_norm_encode(nrm[i].x, nrm[i].y, nrm[i].z, &qn);
        if (rc != ZMP_OK) return rc;
        rc = zmp_write_u16(w, qp.x);
        if (rc != ZMP_OK) return rc;
        rc = zmp_write_u16(w, qp.y);
        if (rc != ZMP_OK) return rc;
        rc = zmp_write_u16(w, qp.z);
        if (rc != ZMP_OK) return rc;
        rc = zmp_write_u16(w, qn.u);
        if (rc != ZMP_OK) return rc;
        rc = zmp_write_u16(w, qn.v);
        if (rc != ZMP_OK) return rc;
    }
    return ZMP_OK;
}

static int write_indices(struct zmp_writer *w, const uint32_t *idx,
                         uint32_t indices)
{
    uint32_t high = 0;
    uint32_t i;
    for (i = 0; i < indices; i++) {
        int64_t gap = (int64_t)idx[i] - (int64_t)high;
        uint32_t got = 0;
        uint32_t next = 0;
        int rc = zmp_step(high, (int32_t)gap, &got, &next);
        if (rc != ZMP_OK) return rc;
        rc = zmp_write_varint(w, zmp_zigzag((int32_t)gap));
        if (rc != ZMP_OK) return rc;
        high = next;
    }
    return ZMP_OK;
}

static int pack_ptrs(const struct zmp_aabb *box, const struct zmp_vec3 *pos,
                     const struct zmp_vec3 *nrm, uint32_t vertices,
                     const uint32_t *idx, uint32_t indices, uint8_t *dst,
                     size_t cap, size_t *out_n)
{
    if (!out_n) return ZMP_ERR_NULL;
    if (pack_alias(box, pos, nrm, vertices, idx, indices, out_n, sizeof *out_n) ||
        zmp_ranges_overlap(dst, cap, out_n, sizeof *out_n)) return ZMP_ERR_ALIAS;
    *out_n = 0;
    if (!box) return ZMP_ERR_NULL;
    if (!dst) return ZMP_ERR_NOSPACE;
    if (vertices && !pos) return ZMP_ERR_NULL;
    if (vertices && !nrm) return ZMP_ERR_NULL;
    if (indices && !idx) return ZMP_ERR_NULL;
    if ((indices % 3u) != 0u) return ZMP_ERR_RANGE;
    return ZMP_OK;
}

static int write_header(struct zmp_writer *w, const struct zmp_aabb *box,
                        uint32_t vertices, uint32_t indices)
{
    int rc = zmp_write_u32(w, (uint32_t)ZMP_MAGIC);
    if (rc != ZMP_OK) return rc;
    rc = zmp_write_u32(w, vertices);
    if (rc != ZMP_OK) return rc;
    rc = zmp_write_u32(w, indices);
    if (rc != ZMP_OK) return rc;
    return write_box(w, box);
}

int zmp_pack(const struct zmp_aabb *box, const struct zmp_vec3 *pos,
             const struct zmp_vec3 *nrm, uint32_t vertices,
             const uint32_t *idx, uint32_t indices, uint8_t *dst, size_t cap,
             size_t *out_n)
{
    struct zmp_writer w;
    int rc = pack_ptrs(box, pos, nrm, vertices, idx, indices, dst, cap, out_n);
    if (rc != ZMP_OK) return rc;
    if (!zmp_box_ok(box)) return ZMP_ERR_RANGE;
    if (pack_alias(box, pos, nrm, vertices, idx, indices, dst, cap))
        return ZMP_ERR_ALIAS;
    rc = screen_mesh(box, pos, nrm, vertices, idx, indices);
    if (rc != ZMP_OK) return rc;
    rc = zmp_writer_open(&w, dst, cap);
    if (rc != ZMP_OK) return rc;
    rc = write_header(&w, box, vertices, indices);
    if (rc != ZMP_OK) return rc;
    rc = write_verts(&w, box, pos, nrm, vertices);
    if (rc != ZMP_OK) return rc;
    rc = write_indices(&w, idx, indices);
    if (rc != ZMP_OK) return rc;
    *out_n = zmp_writer_bytes(&w);
    return ZMP_OK;
}

static int read_box(struct zmp_reader *r, struct zmp_aabb *box)
{
    int rc = zmp_read_f32(r, &box->min_x);
    if (rc != ZMP_OK) return rc;
    rc = zmp_read_f32(r, &box->min_y);
    if (rc != ZMP_OK) return rc;
    rc = zmp_read_f32(r, &box->min_z);
    if (rc != ZMP_OK) return rc;
    rc = zmp_read_f32(r, &box->max_x);
    if (rc != ZMP_OK) return rc;
    rc = zmp_read_f32(r, &box->max_y);
    if (rc != ZMP_OK) return rc;
    return zmp_read_f32(r, &box->max_z);
}

static int read_header(struct zmp_reader *r, struct zmp_aabb *box,
                       uint32_t *vertices, uint32_t *indices)
{
    uint32_t magic = 0;
    int rc = zmp_read_u32(r, &magic);
    if (rc != ZMP_OK) return rc;
    if (magic != (uint32_t)ZMP_MAGIC) return ZMP_ERR_FORMAT;
    rc = zmp_read_u32(r, vertices);
    if (rc != ZMP_OK) return rc;
    rc = zmp_read_u32(r, indices);
    if (rc != ZMP_OK) return rc;
    if ((*indices % 3u) != 0u) return ZMP_ERR_FORMAT;
    rc = read_box(r, box);
    if (rc != ZMP_OK) return rc;
    if (!zmp_box_ok(box)) return ZMP_ERR_RANGE;
    return ZMP_OK;
}

static int read_vert(struct zmp_reader *r, struct zmp_qpos *qp,
                     struct zmp_qnorm *qn)
{
    int rc = zmp_read_u16(r, &qp->x);
    if (rc != ZMP_OK) return rc;
    rc = zmp_read_u16(r, &qp->y);
    if (rc != ZMP_OK) return rc;
    rc = zmp_read_u16(r, &qp->z);
    if (rc != ZMP_OK) return rc;
    rc = zmp_read_u16(r, &qn->u);
    if (rc != ZMP_OK) return rc;
    return zmp_read_u16(r, &qn->v);
}

static int load_verts(struct zmp_reader *r, const struct zmp_aabb *box,
                      struct zmp_vec3 *pos, struct zmp_vec3 *nrm, uint32_t n,
                      int store)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        struct zmp_qpos qp;
        struct zmp_qnorm qn;
        struct zmp_vec3 tmp_p;
        struct zmp_vec3 tmp_n;
        struct zmp_vec3 *op = store ? &pos[i] : &tmp_p;
        struct zmp_vec3 *on = store ? &nrm[i] : &tmp_n;
        int rc = read_vert(r, &qp, &qn);
        if (rc != ZMP_OK) return rc;
        rc = zmp_pos_decode(box, &qp, op);
        if (rc != ZMP_OK) return rc;
        rc = zmp_norm_decode(&qn, on);
        if (rc != ZMP_OK) return rc;
    }
    return ZMP_OK;
}

static int caps_ok(uint32_t vertices, uint32_t indices, uint32_t pos_cap,
                   uint32_t nrm_cap, uint32_t idx_cap, struct zmp_vec3 *pos,
                   struct zmp_vec3 *nrm, uint32_t *idx)
{
    if (vertices > pos_cap || vertices > nrm_cap || indices > idx_cap)
        return ZMP_ERR_NOSPACE;
    if (vertices && (!pos || !nrm)) return ZMP_ERR_NULL;
    if (indices && !idx) return ZMP_ERR_NULL;
    return ZMP_OK;
}

static int unpack_alias(const uint8_t *src, size_t src_n, struct zmp_aabb *box,
                        struct zmp_vec3 *pos, uint32_t vertices,
                        struct zmp_vec3 *nrm, uint32_t *idx, uint32_t indices)
{
    size_t pos_n = (size_t)vertices * sizeof *pos;
    size_t nrm_n = (size_t)vertices * sizeof *nrm;
    size_t idx_n = (size_t)indices * sizeof *idx;
    if (pack_alias(box, pos, nrm, vertices, idx, indices, src, src_n)) return 1;
    if (zmp_ranges_overlap(box, sizeof *box, pos, pos_n)) return 1;
    if (zmp_ranges_overlap(box, sizeof *box, nrm, nrm_n)) return 1;
    if (zmp_ranges_overlap(box, sizeof *box, idx, idx_n)) return 1;
    if (zmp_ranges_overlap(pos, pos_n, nrm, nrm_n)) return 1;
    if (zmp_ranges_overlap(pos, pos_n, idx, idx_n)) return 1;
    if (zmp_ranges_overlap(nrm, nrm_n, idx, idx_n)) return 1;
    return 0;
}

static int unpack_pass(const uint8_t *src, size_t src_n, struct zmp_aabb *box,
                       struct zmp_vec3 *pos, struct zmp_vec3 *nrm, uint32_t *idx,
                       uint32_t *vertices, uint32_t *indices, int store)
{
    struct zmp_reader r;
    struct zmp_aabb got;
    uint32_t vc = 0;
    uint32_t ic = 0;
    int rc = zmp_reader_open(&r, src, src_n);
    if (rc != ZMP_OK) return rc;
    rc = read_header(&r, &got, &vc, &ic);
    if (rc != ZMP_OK) return rc;
    rc = load_verts(&r, &got, pos, nrm, vc, store);
    if (rc != ZMP_OK) return rc;
    rc = zmp_index_walk(&r, store ? idx : 0, ic, &vc);
    if (rc != ZMP_OK) return rc;
    rc = zmp_reader_done(&r);
    if (rc != ZMP_OK) return rc;
    if (store) {
        *box = got;
        *vertices = vc;
        *indices = ic;
    }
    return ZMP_OK;
}

static int count_alias(const uint32_t *vertices, const uint32_t *indices,
                       const void *buf, size_t bytes)
{
    return zmp_ranges_overlap(vertices, sizeof *vertices, buf, bytes) ||
           zmp_ranges_overlap(indices, sizeof *indices, buf, bytes);
}

static int array_count_alias(const uint32_t *vertices, const uint32_t *indices,
                             const struct zmp_vec3 *pos, uint32_t pos_cap,
                             const struct zmp_vec3 *nrm, uint32_t nrm_cap,
                             const uint32_t *idx, uint32_t idx_cap)
{
    return count_alias(vertices, indices, pos, (size_t)pos_cap * sizeof *pos) ||
           count_alias(vertices, indices, nrm, (size_t)nrm_cap * sizeof *nrm) ||
           count_alias(vertices, indices, idx, (size_t)idx_cap * sizeof *idx);
}

int zmp_unpack(const uint8_t *src, size_t src_n, struct zmp_aabb *box,
               struct zmp_vec3 *pos, uint32_t pos_cap, struct zmp_vec3 *nrm,
               uint32_t nrm_cap, uint32_t *idx, uint32_t idx_cap,
               uint32_t *vertices, uint32_t *indices)
{
    struct zmp_reader r;
    struct zmp_aabb got;
    uint32_t vc = 0;
    uint32_t ic = 0;
    int rc;
    if (!vertices || !indices) return ZMP_ERR_NULL;
    if (zmp_ranges_overlap(vertices, sizeof *vertices, indices, sizeof *indices) ||
        count_alias(vertices, indices, src, src_n) ||
        count_alias(vertices, indices, box, sizeof *box) ||
        array_count_alias(vertices, indices, pos, pos_cap, nrm, nrm_cap, idx, idx_cap))
        return ZMP_ERR_ALIAS;
    *vertices = 0;
    *indices = 0;
    if (!src || !box) return ZMP_ERR_NULL;
    rc = zmp_reader_open(&r, src, src_n);
    if (rc != ZMP_OK) return rc;
    rc = read_header(&r, &got, &vc, &ic);
    if (rc != ZMP_OK) return rc;
    rc = caps_ok(vc, ic, pos_cap, nrm_cap, idx_cap, pos, nrm, idx);
    if (rc != ZMP_OK) return rc;
    if (unpack_alias(src, src_n, box, pos, vc, nrm, idx, ic)) return ZMP_ERR_ALIAS;
    rc = unpack_pass(src, src_n, box, pos, nrm, idx, vertices, indices, 0);
    if (rc != ZMP_OK) return rc;
    return unpack_pass(src, src_n, box, pos, nrm, idx, vertices, indices, 1);
}
