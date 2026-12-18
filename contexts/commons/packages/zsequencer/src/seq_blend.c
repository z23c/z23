/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Multi-sequence blend layer and the deterministic digest. */
#include "zseq_internal.h"

static int layers_check(const zseq_layer *layers, uint32_t n, const void *out,
                        size_t out_bytes)
{
    if (layers == NULL || out == NULL || n == 0u) return ZSEQ_ERR_ARGS;
    if (n > ZSEQ_MAX_LAYERS) return ZSEQ_ERR_CAPACITY;
    bool weighted = false;
    for (uint32_t i = 0; i < n; ++i) {
        const zseq_player *p = layers[i].player;
        if (p == NULL || p->sequence == NULL) return ZSEQ_ERR_ARGS;
        if (!isfinite(layers[i].weight) || layers[i].weight < 0.0)
            return ZSEQ_ERR_VALUE;
        weighted = weighted || layers[i].weight > 0.0;
        if (zseq_overlaps(out, out_bytes, p, sizeof *p) ||
            zseq_aliases_sequence(p->sequence, out, out_bytes))
            return ZSEQ_ERR_ALIAS;
    }
    if (zseq_overlaps(out, out_bytes, layers, (size_t)n * sizeof *layers))
        return ZSEQ_ERR_ALIAS;
    return weighted ? ZSEQ_OK : ZSEQ_ERR_VALUE;
}

/* w_i / sum(w), scaled by the largest weight first so the sum cannot
 * overflow. layers_check guarantees one positive weight. */
static void layer_shares(const zseq_layer *layers, uint32_t n,
                         double share[ZSEQ_MAX_LAYERS])
{
    double largest = 0.0, total = 0.0;
    for (uint32_t i = 0; i < n; ++i)
        largest = fmax(largest, layers[i].weight);
    for (uint32_t i = 0; i < n; ++i) {
        share[i] = layers[i].weight / largest;
        total += share[i];
    }
    for (uint32_t i = 0; i < n; ++i)
        share[i] /= total;
}

int zseq_blend_scalar(const zseq_layer *layers, uint32_t n, uint32_t index,
                      double *out)
{
    int rc = layers_check(layers, n, out, sizeof *out);
    if (rc != ZSEQ_OK) return rc;
    double share[ZSEQ_MAX_LAYERS], mix = 0.0;
    layer_shares(layers, n, share);
    for (uint32_t i = 0; i < n; ++i) {
        const zseq_sequence *s = layers[i].player->sequence;
        if (index >= s->curve_count) return ZSEQ_ERR_ARGS;
        if (share[i] == 0.0) continue;
        double value;
        rc = zseq_curve_eval(&s->curves[index], layers[i].player->time, &value);
        if (rc != ZSEQ_OK) return rc;
        mix += share[i] * value;
    }
    if (!isfinite(mix)) return ZSEQ_ERR_VALUE;
    *out = mix;
    return ZSEQ_OK;
}

/* Positions add by share; rotations slerp by share of the weight so far. */
static void pose_mix(zseq_xform *mix, const zseq_xform *next, double share,
                     double so_far)
{
    for (int i = 0; i < 3; ++i)
        mix->position[i] += share * next->position[i];
    double rotation[4];
    zseq_slerp(mix->rotation, next->rotation, share / so_far, rotation);
    memcpy(mix->rotation, rotation, sizeof rotation);
}

int zseq_blend_xform(const zseq_layer *layers, uint32_t n, uint32_t index,
                     zseq_xform *out)
{
    int rc = layers_check(layers, n, out, sizeof *out);
    if (rc != ZSEQ_OK) return rc;
    double share[ZSEQ_MAX_LAYERS], so_far = 0.0;
    layer_shares(layers, n, share);
    zseq_xform mix = { .rotation = { 0.0, 0.0, 0.0, 1.0 } };
    for (uint32_t i = 0; i < n; ++i) {
        const zseq_sequence *s = layers[i].player->sequence;
        if (index >= s->xform_count) return ZSEQ_ERR_ARGS;
        if (share[i] == 0.0) continue;
        zseq_xform pose;
        rc = zseq_xform_eval(&s->xforms[index], layers[i].player->time, &pose);
        if (rc != ZSEQ_OK) return rc;
        so_far += share[i];
        pose_mix(&mix, &pose, share[i], so_far);
    }
    for (int i = 0; i < 3; ++i)
        if (!isfinite(mix.position[i])) return ZSEQ_ERR_VALUE;
    *out = mix;
    return ZSEQ_OK;
}

/* FNV-1a-64 over a fixed little-endian encoding. */
static uint64_t mix_u64(uint64_t hash, uint64_t value)
{
    for (int i = 0; i < 8; ++i)
        hash = (hash ^ ((value >> (8 * i)) & 0xffu)) * UINT64_C(1099511628211);
    return hash;
}

static uint64_t mix_f64(uint64_t hash, const double *v, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        const double canonical = v[i] == 0.0 ? 0.0 : v[i]; /* folds -0 */
        uint64_t bits;
        memcpy(&bits, &canonical, sizeof bits);
        hash = mix_u64(hash, bits);
    }
    return hash;
}

static uint64_t mix_curves(uint64_t h, const zseq_sequence *s)
{
    h = mix_u64(h, s->curve_count);
    for (uint32_t i = 0; i < s->curve_count; ++i) {
        const zseq_curve *c = &s->curves[i];
        h = mix_u64(mix_u64(h, c->count), (uint64_t)c->interp);
        for (uint32_t k = 0; k < c->count; ++k) {
            const zseq_key *key = &c->keys[k];
            const double v[4] = { key->time, key->value, key->tan_in,
                                  key->tan_out };
            h = mix_f64(h, v, 4);
        }
    }
    return h;
}

static uint64_t mix_xforms(uint64_t h, const zseq_sequence *s)
{
    h = mix_u64(h, s->xform_count);
    for (uint32_t i = 0; i < s->xform_count; ++i) {
        const zseq_xform_track *t = &s->xforms[i];
        h = mix_u64(mix_u64(h, t->count), (uint64_t)t->interp);
        for (uint32_t k = 0; k < t->count; ++k) {
            h = mix_f64(h, &t->keys[k].time, 1);
            h = mix_f64(h, t->keys[k].position, 3);
            h = mix_f64(h, t->keys[k].rotation, 4);
        }
    }
    return h;
}

static uint64_t mix_events(uint64_t h, const zseq_sequence *s)
{
    h = mix_u64(h, s->event_count);
    for (uint32_t i = 0; i < s->event_count; ++i) {
        const zseq_event *e = &s->events[i];
        const double v[3] = { e->start, e->duration, e->fade };
        h = mix_f64(h, v, 3);
        h = mix_u64(mix_u64(mix_u64(h, (uint64_t)e->kind), e->actor), e->value);
        for (size_t c = 0; c < sizeof e->text && e->text[c] != '\0'; ++c)
            h = mix_u64(h, (unsigned char)e->text[c]);
        h = mix_u64(h, 0u);
    }
    return h;
}

int zseq_digest(const zseq_player *p, uint64_t *out)
{
    if (p == NULL || p->sequence == NULL || out == NULL) return ZSEQ_ERR_ARGS;
    const int rc = zseq_sequence_validate(p->sequence);
    if (rc != ZSEQ_OK) return rc;
    if (zseq_overlaps(out, sizeof *out, p, sizeof *p) ||
        zseq_aliases_sequence(p->sequence, out, sizeof *out))
        return ZSEQ_ERR_ALIAS;
    const zseq_sequence *s = p->sequence;
    uint64_t h = UINT64_C(14695981039346656037);
    h = mix_f64(h, &s->duration, 1);
    h = mix_u64(h, s->default_camera);
    h = mix_events(mix_xforms(mix_curves(h, s), s), s);
    const double state[3] = { p->time, p->speed, p->time_error };
    h = mix_f64(h, state, 3);
    h = mix_u64(mix_u64(h, (uint64_t)p->mode), (uint64_t)(p->bounce > 0));
    *out = mix_u64(mix_u64(h, p->playing), p->start_pending);
    return ZSEQ_OK;
}
