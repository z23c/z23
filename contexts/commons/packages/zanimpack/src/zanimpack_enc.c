/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zanimpack_priv.h"

static int alias_in(const zanimpack_clip_in *in, const uint8_t *out, size_t cap)
{
    uint16_t i;
    size_t tn;
    if (zap_overlap(in, sizeof *in, out, cap)) return 1;
    if (in->track_count > ZANIMPACK_MAX_TRACKS) return 0;
    if (!in->tracks) return 0;
    tn = sizeof(zanimpack_track_in) * in->track_count;
    if (zap_overlap(in->tracks, tn, out, cap)) return 1;
    for (i = 0; i < in->track_count; i++) {
        uint16_t kc = in->tracks[i].key_count;
        size_t kn;
        if (kc == 0) continue;
        if (kc > ZANIMPACK_MAX_KEYS) continue;
        if (!in->tracks[i].keys) continue;
        kn = sizeof(zanimpack_sample) * kc;
        if (zap_overlap(in->tracks[i].keys, kn, out, cap)) return 1;
    }
    return 0;
}

static int write_bytes(zap_buf *b, const uint8_t *s, unsigned n)
{
    unsigned i;
    for (i = 0; i < n; i++) {
        if (zap_wle(b, s[i], 1)) return b->err;
    }
    return 0;
}

static int write_vec_key(zap_buf *b, int64_t t, double x, double y, double z,
                         const zap_plan *p)
{
    if (zap_wle(b, (uint64_t)t, 8)) return b->err;
    if (zap_wle(b, zap_q16(x, p->min_x, p->max_x), 2)) return b->err;
    if (zap_wle(b, zap_q16(y, p->min_y, p->max_y), 2)) return b->err;
    if (zap_wle(b, zap_q16(z, p->min_z, p->max_z), 2)) return b->err;
    return 0;
}

static int write_rot_key(zap_buf *b, int64_t t, const zanimpack_quat *q)
{
    uint8_t packed[6];
    int rc = zanimpack_quat_pack(q, packed);
    if (rc) return rc;
    if (zap_wle(b, (uint64_t)t, 8)) return b->err;
    return write_bytes(b, packed, 6);
}

static int write_box(zap_buf *b, const zap_plan *p)
{
    if (zap_wf64(b, p->min_x)) return b->err;
    if (zap_wf64(b, p->min_y)) return b->err;
    if (zap_wf64(b, p->min_z)) return b->err;
    if (zap_wf64(b, p->max_x)) return b->err;
    if (zap_wf64(b, p->max_y)) return b->err;
    if (zap_wf64(b, p->max_z)) return b->err;
    return 0;
}

static int write_prefix(zap_buf *b, const zap_plan *p)
{
    unsigned flags = 0;
    if (p->constant) flags = ZAP_F_CONST;
    if (zap_wle(b, p->bone, 2)) return b->err;
    if (zap_wle(b, p->channel, 1)) return b->err;
    if (zap_wle(b, flags, 1)) return b->err;
    if (zap_wle(b, p->stored, 2)) return b->err;
    if (p->channel != ZANIMPACK_CH_ROT) return write_box(b, p);
    return 0;
}

static int write_keys(zap_buf *b, const zap_plan *p)
{
    uint16_t i;
    if (p->constant && p->channel == ZANIMPACK_CH_ROT)
        return write_rot_key(b, p->t0, &p->qmean);
    if (p->constant)
        return write_vec_key(b, p->t0, p->min_x, p->min_y, p->min_z, p);
    for (i = 0; i < p->src_n; i++) {
        const zanimpack_sample *s = &p->keys[i];
        int rc;
        if (p->channel == ZANIMPACK_CH_ROT)
            rc = write_rot_key(b, s->time_us, &s->q);
        else
            rc = write_vec_key(b, s->time_us, s->v.x, s->v.y, s->v.z, p);
        if (rc) return rc;
    }
    return 0;
}

static int write_header(zap_buf *b, const zanimpack_clip_in *clip)
{
    if (zap_wle(b, (uint64_t)'Z', 1)) return b->err;
    if (zap_wle(b, (uint64_t)'A', 1)) return b->err;
    if (zap_wle(b, (uint64_t)'N', 1)) return b->err;
    if (zap_wle(b, (uint64_t)'1', 1)) return b->err;
    if (zap_wle(b, 1, 1)) return b->err;
    if (zap_wle(b, 0, 1)) return b->err;
    if (zap_wle(b, clip->track_count, 2)) return b->err;
    if (zap_wle(b, (uint64_t)clip->duration_us, 8)) return b->err;
    return 0;
}

static int plan_all(const zanimpack_clip_in *clip, zap_plan *plans)
{
    uint16_t i;
    for (i = 0; i < clip->track_count; i++) {
        int rc = zap_plan_one(&clip->tracks[i], clip->duration_us, &plans[i]);
        if (rc) return rc;
    }
    return 0;
}

static int write_all(zap_buf *b, const zap_plan *plans, uint16_t n)
{
    uint16_t i;
    for (i = 0; i < n; i++) {
        int rc = write_prefix(b, &plans[i]);
        if (rc) return rc;
        rc = write_keys(b, &plans[i]);
        if (rc) return rc;
    }
    return 0;
}

size_t zanimpack_bound(uint16_t track_count, uint16_t keys_per_track)
{
    size_t per;
    if (track_count > ZANIMPACK_MAX_TRACKS) return 0;
    if (keys_per_track == 0) return 0;
    if (keys_per_track > ZANIMPACK_MAX_KEYS) return 0;
    per = (size_t)ZAP_TRACK + (size_t)ZAP_AABB;
    per += (size_t)keys_per_track * (size_t)ZAP_KEY;
    return (size_t)ZAP_HDR + (size_t)track_count * per;
}

int zanimpack_encode(const zanimpack_clip_in *clip, uint8_t *out, size_t cap,
                     size_t *out_n)
{
    zap_plan plans[ZANIMPACK_MAX_TRACKS];
    zap_buf b;
    int rc;
    if (!clip || !out || !out_n) return ZANIMPACK_ERR_NULL;
    *out_n = 0;
    if (clip->track_count > ZANIMPACK_MAX_TRACKS) return ZANIMPACK_ERR_RANGE;
    if (clip->duration_us < 0) return ZANIMPACK_ERR_RANGE;
    if (clip->track_count && !clip->tracks) return ZANIMPACK_ERR_NULL;
    if (alias_in(clip, out, cap)) return ZANIMPACK_ERR_ALIAS;
    rc = plan_all(clip, plans);
    if (rc) return rc;
    b.p = out;
    b.n = 0;
    b.cap = cap;
    b.err = 0;
    rc = write_header(&b, clip);
    if (rc) return rc;
    rc = write_all(&b, plans, clip->track_count);
    if (rc) return rc;
    *out_n = b.n;
    return ZANIMPACK_OK;
}
