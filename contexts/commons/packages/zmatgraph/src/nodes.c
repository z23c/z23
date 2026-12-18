/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <math.h>

static double arithmetic(zmg_op op, double a, double b, double c)
{
    switch (op) {
    case ZMG_ADD: return a + b;
    case ZMG_SUB: return a - b;
    case ZMG_MUL: return a * b;
    case ZMG_DIV: return b == 0 ? NAN : a / b;
    case ZMG_LERP: return zmg_mix(a, b, zmg_clamp(c, 0, 1));
    case ZMG_CLAMP: return b <= c ? zmg_clamp(a, b, c) : NAN;
    case ZMG_POW: return pow(a, b);
    default: return NAN;
    }
}

static zmg_value uv_transform(zmg_value uv, zmg_value scale, zmg_value offset, double angle)
{
    double x = uv.v[0] * scale.v[0], y = uv.v[1] * scale.v[1];
    double c = cos(angle), s = sin(angle);
    return (zmg_value){{x * c - y * s + offset.v[0], x * s + y * c + offset.v[1]}};
}

/* Wrap lattice coordinates before converting, including very large negatives. */
static uint32_t cell(double x)
{
    double wrapped = fmod(x, 65536);
    if (wrapped < 0)
        wrapped += 65536;
    return (uint32_t)wrapped;
}

static double lattice(uint32_t x, uint32_t y, uint32_t seed)
{
    uint32_t h = (x & 65535u) | ((y & 65535u) << 16);
    h ^= seed;
    h = (uint32_t)((uint64_t)((h >> 16) ^ h) * UINT32_C(0x7feb352d));
    h = (uint32_t)((uint64_t)((h >> 15) ^ h) * UINT32_C(0x846ca68b));
    return (double)((h >> 16) ^ h) / UINT32_MAX;
}

static double noise(zmg_value uv, uint32_t seed)
{
    double u = floor(uv.v[0]), v = floor(uv.v[1]);
    uint32_t x = cell(u), y = cell(v);
    double s = uv.v[0] - u, t = uv.v[1] - v;
    s = s * s * (3 - 2 * s);
    t = t * t * (3 - 2 * t);
    double a = zmg_mix(lattice(x, y, seed), lattice(x + 1, y, seed), s);
    double b = zmg_mix(lattice(x, y + 1, seed), lattice(x + 1, y + 1, seed), s);
    return zmg_mix(a, b, t);
}

static enum zcontract_err sample(const zmg_node *node, const zmg_context *ctx,
                                 const double uv[2], zmg_value *out)
{
    if (!ctx->sample)
        return ZCONTRACT_NOT_FOUND;
    zmg_value rgba = {{NAN, NAN, NAN, NAN}};
    enum zcontract_err err = ctx->sample(ctx->sample_context, ctx->textures,
                                        node->slot, uv, &rgba);
    if (err != ZCONTRACT_OK)
        return err;
    if (!zmg_finite(rgba, 4))
        return ZCONTRACT_INVALID_ARG;
    for (unsigned i = 0; i < (unsigned)node->type; ++i)
        out->v[i] = rgba.v[node->channel + i];
    return ZCONTRACT_OK;
}

static enum zcontract_err triplanar(const zmg_node *node, const zmg_context *ctx,
                                    zmg_value pos, zmg_value n, zmg_value *out)
{
    if (!zmg_normalize(&n, 3))
        return ZCONTRACT_OUT_OF_RANGE;
    double total = fabs(n.v[0]) + fabs(n.v[1]) + fabs(n.v[2]);
    for (unsigned axis = 0; axis < 3; ++axis) {
        if (n.v[axis] == 0)
            continue;
        double uv[2] = {pos.v[(axis + 1) % 3], pos.v[(axis + 2) % 3]};
        zmg_value value = {0};
        enum zcontract_err err = sample(node, ctx, uv, &value);
        if (err != ZCONTRACT_OK)
            return err;
        double weight = fabs(n.v[axis]) / total;
        for (unsigned lane = 0; lane < (unsigned)node->type; ++lane)
            out->v[lane] += weight * value.v[lane];
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err sample_node(const zmg_node *node, const zmg_context *ctx,
                                      zmg_value a, zmg_value b, zmg_value *out)
{
    switch (node->op) {
    case ZMG_CHECKER:
        out->v[0] = (cell(floor(a.v[0])) ^ cell(floor(a.v[1]))) & 1u;
        return ZCONTRACT_OK;
    case ZMG_NOISE:
        out->v[0] = noise(a, node->slot);
        return ZCONTRACT_OK;
    case ZMG_TEXTURE:
        return sample(node, ctx, a.v, out);
    case ZMG_TRIPLANAR:
        return triplanar(node, ctx, a, b, out);
    case ZMG_COLOR_CONVERT: {
        zrc_vec3 rgb;
        if (!zrc_convert(node->from_space, node->to_space, zmg_xyz(a), &rgb))
            return ZCONTRACT_OUT_OF_RANGE;
        *out = zmg_vec(rgb);
        return ZCONTRACT_OK;
    }
    default:
        return ZCONTRACT_CORRUPT;
    }
}

static enum zcontract_err math_node(const zmg_node *node, const zmg_value *args, zmg_value *out)
{
    zmg_value a = args[0], b = args[1], c = args[2];
    switch (node->op) {
    case ZMG_DOT:
        for (unsigned i = 0; i < 4; ++i)
            out->v[0] += a.v[i] * b.v[i];
        break;
    case ZMG_NORMALIZE:
        *out = a;
        if (!zmg_normalize(out, node->type))
            return ZCONTRACT_OUT_OF_RANGE;
        break;
    case ZMG_FRESNEL:
        if (a.v[0] < 1)
            return ZCONTRACT_OUT_OF_RANGE;
        out->v[0] = zmg_fresnel(zmg_ior_f0(a.v[0]), b.v[0]);
        break;
    case ZMG_UV_TRANSFORM:
        *out = uv_transform(a, b, c, args[3].v[0]);
        break;
    default:
        for (unsigned i = 0; i < (unsigned)node->type; ++i) {
            double lane = node->op == ZMG_LERP ? c.v[0] : c.v[i];
            out->v[i] = arithmetic(node->op, a.v[i], b.v[i], lane);
        }
        break;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err compute(const zmg_node *node, const zmg_context *ctx,
                                  const zmg_value *values, zmg_value *out)
{
    switch (node->op) {
    case ZMG_CONST: case ZMG_PARAM:
        for (unsigned i = 0; i < (unsigned)node->type; ++i)
            out->v[i] = node->value.v[i];
        return ZCONTRACT_OK;
    case ZMG_UV:
        *out = (zmg_value){{ctx->uv[0], ctx->uv[1]}};
        return ZCONTRACT_OK;
    case ZMG_WORLD_POS:
        *out = zmg_vec(ctx->world_pos);
        return ZCONTRACT_OK;
    case ZMG_WORLD_NORMAL:
        *out = zmg_vec(ctx->world_normal);
        return ZCONTRACT_OK;
    case ZMG_VIEW_DIR:
        *out = zmg_vec(ctx->view_dir);
        return ZCONTRACT_OK;
    default:
        break;
    }
    zmg_value args[4] = {0};
    for (unsigned i = 0; i < 4; ++i)
        if (node->input[i])
            args[i] = values[node->input[i] - 1];
    if (node->op >= ZMG_CHECKER)
        return sample_node(node, ctx, args[0], args[1], out);
    return math_node(node, args, out);
}

enum zcontract_err zmg_node_eval(const zmg_node *node, const zmg_context *ctx,
                                 const zmg_value *values, zmg_value *out)
{
    zmg_value value = {0};
    enum zcontract_err err = compute(node, ctx, values, &value);
    if (err != ZCONTRACT_OK)
        return err;
    if (!zmg_finite(value, node->type))
        return ZCONTRACT_OUT_OF_RANGE;
    *out = value;
    return ZCONTRACT_OK;
}
