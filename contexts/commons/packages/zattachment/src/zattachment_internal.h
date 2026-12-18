/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZATTACHMENT_INTERNAL_H
#define ZATTACHMENT_INTERNAL_H

#include "zattachment/zattachment.h"

#define ZATT_REGISTRY_MAGIC UINT32_C(0x5a415454)
#define ZATT_BINDING_TAG UINT8_C(0x41)

static inline bool zatt_registry_ok(const zatt_registry *reg)
{
    return reg && reg->magic == ZATT_REGISTRY_MAGIC &&
           reg->host_count <= reg->host_capacity &&
           reg->socket_count <= reg->socket_capacity &&
           reg->binding_count <= reg->binding_capacity &&
           (!reg->host_capacity || reg->hosts) &&
           (!reg->socket_capacity || reg->sockets) &&
           (!reg->binding_capacity || reg->bindings);
}

#endif
