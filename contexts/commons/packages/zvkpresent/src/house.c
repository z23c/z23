/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool valid_texture(const struct zvp_texture *texture)
{
    if (!texture->rgba || !texture->extent.width || !texture->extent.height) return false;
    size_t texels = texture->bytes / 4;
    return texture->extent.width <= texels / texture->extent.height;
}

static bool valid_mesh(const struct zvp_mesh *mesh)
{
    if (!mesh || !mesh->vertices || !mesh->indices || !mesh->vertex_count ||
        !mesh->index_count || mesh->index_count % 3 || !valid_texture(&mesh->texture))
        return false;
    if (mesh->vertex_count > UINT32_MAX / sizeof(struct zvp_vertex) ||
        mesh->index_count > UINT32_MAX / sizeof(uint32_t)) return false;
    for (uint32_t i = 0; i < mesh->index_count; ++i) {
        if (mesh->indices[i] >= mesh->vertex_count) return false;
    }
    return true;
}

static bool valid_gpu(const struct zvp_mesh_gpu *gpu)
{
    return gpu && gpu->vertices && gpu->indices && gpu->descriptors.handle &&
           gpu->descriptors.layout;
}

enum zvp_status zvp_mesh_upload(struct zvp_presenter *p, const struct zvp_upload *upload,
                                const struct zvp_mesh *mesh, struct zvp_mesh_gpu *out)
{
    if (!p || !p->device.dispatch || !upload || !upload->write || !upload->release ||
        !out || !valid_mesh(mesh)) return ZVP_INVALID;
    if (p->lost) return ZVP_DEVICE_LOST;
    struct zvp_mesh_gpu buffers = {0};
    enum zvp_status status = zvp_vk(p, upload->write(upload->context, mesh, &buffers));
    if (status == ZVP_OK && !valid_gpu(&buffers)) status = ZVP_DRIVER_ERROR;
    if (status != ZVP_OK) {
        upload->release(upload->context, &buffers);
        return status;
    }
    *out = buffers;
    return ZVP_OK;
}

enum zvp_status zvp_house_pass(zcmdbuf_encoder *encoder, struct zvp_pass *pass,
                              const struct zvp_mesh *mesh, const struct zvp_mesh_gpu *gpu,
                              uint32_t pass_id, uint32_t pipeline_id)
{
    if (!encoder || !encoder->storage || !pass || !valid_mesh(mesh) || !valid_gpu(gpu))
        return ZVP_INVALID;
    if (encoder->length || encoder->error != ZCMDBUF_OK) return ZVP_STATE;
    const struct {
        zcmdbuf_opcode opcode;
        uint32_t args[3];
        size_t count;
    } commands[] = {
        {ZCMDBUF_OP_BEGIN_PASS, {pass_id}, 1},
        {ZCMDBUF_OP_BIND_PIPELINE, {pipeline_id}, 1},
        {ZCMDBUF_OP_BIND_DESC_SET, {0, gpu->descriptors.id}, 2},
        {ZCMDBUF_OP_BIND_VB, {mesh->vertex_count * sizeof(struct zvp_vertex), 0,
                             sizeof(struct zvp_vertex)}, 3},
        {ZCMDBUF_OP_BIND_IB, {mesh->index_count * sizeof(uint32_t), 0, sizeof(uint32_t)}, 3},
        {ZCMDBUF_OP_DRAW_INDEXED, {mesh->index_count, 0, 1}, 3},
        {ZCMDBUF_OP_END_PASS, {0}, 0}
    };
    if (encoder->capacity / ZCMDBUF_PACKET_SIZE < sizeof commands / sizeof commands[0])
        return ZVP_CAPACITY;
    for (size_t i = 0; i < sizeof commands / sizeof commands[0]; ++i) {
        if (zcmdbuf_encoder_emit(encoder, commands[i].opcode, commands[i].args,
                                  commands[i].count) != ZCMDBUF_OK) return ZVP_INVALID;
    }
    if (zcmdbuf_encoder_finish(encoder) != ZCMDBUF_OK) return ZVP_INVALID;
    *pass = (struct zvp_pass){pass_id, encoder->storage, encoder->length,
                              gpu->vertices, gpu->indices};
    return ZVP_OK;
}

enum zvp_status zvp_render_house(struct zvp_presenter *p, const struct zvp_house_frame *house,
                                 void *scratch, size_t capacity, struct zvp_result *result)
{
    if (!p || !house || !scratch || !result) return ZVP_INVALID;
    *result = (struct zvp_result){0};
    zcmdbuf_encoder encoder;
    if (zcmdbuf_encoder_init(&encoder, scratch, capacity) != ZCMDBUF_OK) return ZVP_INVALID;
    struct zvp_pass pass;
    enum zvp_status status = zvp_house_pass(&encoder, &pass, house->mesh, house->gpu,
                                            house->pass_id, house->pipeline.id);
    if (status != ZVP_OK) return status;
    const struct zvp_frame frame = {
        .plan = house->plan, .passes = &pass, .pass_count = 1,
        .pipelines = &house->pipeline, .pipeline_count = 1,
        .sets = &house->gpu->descriptors, .set_count = 1,
        .color_resource = house->color_resource, .depth = house->depth,
        .generation = house->generation
    };
    return zvp_execute(p, &frame, result);
}
