/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <math.h>

bool zmg_finite(zmg_value value, unsigned lanes)
{
    for (unsigned i = 0; i < lanes; ++i)
        if (!isfinite(value.v[i]))
            return false;
    return true;
}

double zmg_clamp(double x, double low, double high)
{
    return fmin(fmax(x, low), high);
}

double zmg_mix(double a, double b, double t)
{
    if (signbit(a) == signbit(b))
        return a + (b - a) * t;
    return (1 - t) * a + t * b;
}

double zmg_fresnel(double f0, double cosine)
{
    double x = 1 - zmg_clamp(cosine, 0, 1);
    double x2 = x * x;
    return zmg_mix(f0, 1, x2 * x2 * x);
}

double zmg_ior_f0(double ior)
{
    double r = (ior - 1) / (ior + 1);
    return r * r;
}

zmg_value zmg_vec(zrc_vec3 v)
{
    return (zmg_value){{v.x, v.y, v.z}};
}

zrc_vec3 zmg_xyz(zmg_value v)
{
    return (zrc_vec3){v.v[0], v.v[1], v.v[2]};
}

bool zmg_normalize(zmg_value *value, unsigned lanes)
{
    double scale = 0;
    for (unsigned i = 0; i < lanes; ++i)
        scale = fmax(scale, fabs(value->v[i]));
    if (scale == 0)
        return false;
    double length2 = 0;
    for (unsigned i = 0; i < lanes; ++i) {
        value->v[i] /= scale;
        length2 += value->v[i] * value->v[i];
    }
    double length = sqrt(length2);
    for (unsigned i = 0; i < lanes; ++i)
        value->v[i] /= length;
    return true;
}

bool zmg_ready(const zmg_graph *graph)
{
    return graph && graph->count && graph->count <= ZMG_MAX_NODES &&
           graph->nodes[0].op == ZMG_OUTPUT;
}

static enum zcontract_err check_override(const zmg_graph *graph,
                                        const zmg_override *item, uint64_t *mask)
{
    if (item->slot >= ZMG_MAX_PARAMETERS)
        return ZCONTRACT_OUT_OF_RANGE;
    zmg_socket socket = graph->parameters[item->slot];
    if (!socket)
        return ZCONTRACT_NOT_FOUND;
    const zmg_node *param = &graph->nodes[socket - 1];
    uint64_t bit = UINT64_C(1) << item->slot;
    if ((*mask & bit) || item->type != param->type || !zmg_finite(item->value, param->type))
        return ZCONTRACT_INVALID_ARG;
    if (socket == graph->ior_parameter && item->value.v[0] < 1)
        return ZCONTRACT_OUT_OF_RANGE;
    *mask |= bit;
    return ZCONTRACT_OK;
}

enum zcontract_err zmg_instance_init(const zmg_graph *graph,
                                    const zmg_override *overrides, size_t count,
                                    zmg_instance *out)
{
    if (!zmg_ready(graph) || !out || (count && !overrides))
        return ZCONTRACT_INVALID_ARG;
    if (count > ZMG_MAX_PARAMETERS)
        return ZCONTRACT_CAPACITY;
    zmg_instance instance = {.graph = graph, .overrides = overrides, .count = count};
    for (size_t i = 0; i < count; ++i) {
        enum zcontract_err err = check_override(graph, &overrides[i], &instance.overridden);
        if (err != ZCONTRACT_OK)
            return err;
    }
    *out = instance;
    return ZCONTRACT_OK;
}

static void load_overrides(zmg_workspace *work, const zmg_instance *instance)
{
    for (size_t i = 0; i < instance->count; ++i) {
        const zmg_override *item = &instance->overrides[i];
        zmg_socket socket = instance->graph->parameters[item->slot];
        zmg_value *value = &work->values[socket - 1];
        *value = (zmg_value){0};
        for (unsigned lane = 0; lane < (unsigned)item->type; ++lane)
            value->v[lane] = item->value.v[lane];
    }
}

static bool prepare_context(const zmg_context *context, zmg_context *ctx)
{
    zmg_value normal = zmg_vec(context->world_normal);
    zmg_value view = zmg_vec(context->view_dir);
    if (!isfinite(context->uv[0]) || !isfinite(context->uv[1]) ||
        !zmg_finite(zmg_vec(context->world_pos), 3) ||
        !zmg_finite(normal, 3) || !zmg_finite(view, 3))
        return false;
    if (!zmg_normalize(&normal, 3) || !zmg_normalize(&view, 3))
        return false;
    *ctx = *context;
    ctx->world_normal = zmg_xyz(normal);
    ctx->view_dir = zmg_xyz(view);
    return true;
}

static enum zcontract_err eval_values(const zmg_graph *graph, uint64_t overridden,
                                     const zmg_context *ctx, zmg_value *values)
{
    /* The unique output is last among its dependencies. */
    for (unsigned i = 0; i + 1u < graph->count; ++i) {
        unsigned index = graph->order[i] - 1u;
        const zmg_node *node = &graph->nodes[index];
        if (node->op == ZMG_PARAM && (overridden & (UINT64_C(1) << node->slot)))
            continue;
        enum zcontract_err err = zmg_node_eval(node, ctx, values, &values[index]);
        if (err != ZCONTRACT_OK)
            return err;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zmg_eval(const zmg_graph *graph, const zmg_instance *instance,
                           const zmg_context *context, zmg_workspace *work,
                           zmg_result *out)
{
    if (!zmg_ready(graph) || !context || !work || !out)
        return ZCONTRACT_INVALID_ARG;
    if (instance && instance->graph != graph)
        return ZCONTRACT_STALE_HANDLE;
    zmg_context ctx;
    if (!prepare_context(context, &ctx))
        return ZCONTRACT_INVALID_ARG;
    if (instance)
        load_overrides(work, instance);
    enum zcontract_err err = eval_values(graph, instance ? instance->overridden : 0,
                                        &ctx, work->values);
    if (err != ZCONTRACT_OK)
        return err;
    return zmg_surface(&graph->nodes[0], &ctx, work->values, out);
}
