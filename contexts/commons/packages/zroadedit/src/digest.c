/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <float.h>

static_assert(FLT_RADIX == 2 && DBL_MANT_DIG <= 63);

static void hash_word(struct zcontract_digest *digest, uint64_t value)
{
    uint8_t bytes[8];
    for (size_t i = 0; i < sizeof bytes; ++i) {
        bytes[i] = (uint8_t)value;
        value >>= 8;
    }
    zcontract_digest_update(digest, bytes, sizeof bytes);
}

static void hash_real(struct zcontract_digest *digest, double value)
{
    /* Sign, signed exponent and a 63-bit significand are endian independent. */
    int exponent = 0;
    uint64_t significand = 0;
    uint64_t classification = signbit(value) ? 1 : 0;
    if (isfinite(value)) {
        double fraction = frexp(fabs(value), &exponent);
        significand = (uint64_t)ldexp(fraction, 63);
    } else {
        classification += isnan(value) ? 4 : 2;
    }
    hash_word(digest, classification);
    hash_word(digest, (uint64_t)exponent);
    hash_word(digest, significand);
}

static void hash_vec(struct zcontract_digest *digest, zre_vec v)
{
    hash_real(digest, v.x);
    hash_real(digest, v.y);
    hash_real(digest, v.z);
}

static void hash_segment(struct zcontract_digest *digest, const zre_segment *s)
{
    hash_word(digest, 2);
    hash_word(digest, s->seg_id);
    hash_word(digest, s->start_node);
    hash_word(digest, s->end_node);
    hash_vec(digest, s->tan_start);
    hash_vec(digest, s->tan_end);
    hash_word(digest, (uint64_t)s->template_kind);
    hash_word(digest, s->lanes_fwd);
    hash_word(digest, s->lanes_rev);
    hash_real(digest, s->lane_width_m);
    hash_real(digest, s->sidewalk_w_m);
    hash_real(digest, s->speed_limit_mps);
    hash_real(digest, s->max_grade);
}

uint64_t zre_digest(const zre_network *net)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    hash_word(&digest, net->last_node);
    hash_word(&digest, net->last_segment);
    for (size_t i = 0; i < net->node_capacity; ++i) {
        const zre_node *node = &net->nodes[i];
        if (!node->node_id)
            continue;
        hash_word(&digest, 1);
        hash_word(&digest, node->node_id);
        hash_vec(&digest, node->pos_xyz);
        hash_word(&digest, (uint64_t)node->junction_kind);
    }
    for (size_t i = 0; i < net->segment_capacity; ++i)
        if (net->segments[i].seg_id)
            hash_segment(&digest, &net->segments[i]);
    return zcontract_digest_finish(&digest);
}
