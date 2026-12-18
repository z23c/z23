/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMESHPACK_H
#define ZMESHPACK_H

#include <stddef.h>
#include <stdint.h>

/* Caller-owned mesh codec. Value types below are plain
   data the caller stores; none of them hides a buffer.
   Positions are 16-bit codes on an axis-aligned box. The longest side
   is the extent. Round-trip Euclidean error is at most extent/65534.
   Normals are a 16-bit octahedral pair. z <= 0 folds into the square.
   Decoding yields a vector whose length differs from 1 by less than
   1e-6. Angular error on the sphere stays under 0.05 degrees.
   Triangle indices are high-water residuals, zigzagged, then 7-bit
   groups. The reader stops at a short buffer, a non-canonical group,
   or a residual that does not fit. */

enum {
    ZMP_OK = 0,
    ZMP_ERR_NULL = 1,
    ZMP_ERR_RANGE = 2,
    ZMP_ERR_NOSPACE = 3,
    ZMP_ERR_FORMAT = 4,
    ZMP_ERR_ALIAS = 5,
    ZMP_ERR_OVERFLOW = 6
};

enum {
    ZMP_MAGIC = 0x31504D5A, /* bytes 5A 4D 50 31, low byte first */
    ZMP_HEADER_BYTES = 36,
    ZMP_VERTEX_BYTES = 10
};

struct zmp_aabb {
    float min_x, min_y, min_z;
    float max_x, max_y, max_z;
};

struct zmp_vec3 {
    float x, y, z;
};

struct zmp_qpos {
    uint16_t x, y, z;
};

struct zmp_qnorm {
    uint16_t u, v;
};

/* Bit cursor over a caller buffer. bit is the next bit index.
   Low bit of each value is written first. status sticks at the
   first refusal. */
struct zmp_reader { // hardening-ok: standalone zero-dep capsule bit-stream cursor
    const uint8_t *data;
    size_t size;
    size_t bit;
    int status;
};

int zmp_reader_open(struct zmp_reader *r, const uint8_t *data, size_t size);
int zmp_read_bits(struct zmp_reader *r, unsigned width, uint32_t *out);
int zmp_read_u16(struct zmp_reader *r, uint16_t *out);
int zmp_read_u32(struct zmp_reader *r, uint32_t *out);
int zmp_read_f32(struct zmp_reader *r, float *out);
int zmp_read_varint(struct zmp_reader *r, uint32_t *out);
int zmp_reader_done(const struct zmp_reader *r);

int zmp_pos_encode(const struct zmp_aabb *box, float x, float y, float z,
                   struct zmp_qpos *out);
int zmp_pos_decode(const struct zmp_aabb *box, const struct zmp_qpos *q,
                   struct zmp_vec3 *out);

int zmp_norm_encode(float x, float y, float z, struct zmp_qnorm *out);
int zmp_norm_decode(const struct zmp_qnorm *q, struct zmp_vec3 *out);

int zmp_index_encode(const uint32_t *idx, size_t count,
                     uint8_t *dst, size_t cap, size_t *out_n);
int zmp_index_decode(const uint8_t *src, size_t src_n,
                     uint32_t *idx, size_t count, size_t *out_n);

/* Worst-case packed size, or 0 when the product does not fit. */
size_t zmp_pack_bound(uint32_t vertices, uint32_t indices);

int zmp_pack(const struct zmp_aabb *box,
             const struct zmp_vec3 *pos, const struct zmp_vec3 *nrm,
             uint32_t vertices, const uint32_t *idx, uint32_t indices,
             uint8_t *dst, size_t cap, size_t *out_n);

int zmp_unpack(const uint8_t *src, size_t src_n, struct zmp_aabb *box,
               struct zmp_vec3 *pos, uint32_t pos_cap,
               struct zmp_vec3 *nrm, uint32_t nrm_cap,
               uint32_t *idx, uint32_t idx_cap,
               uint32_t *vertices, uint32_t *indices);

#endif
