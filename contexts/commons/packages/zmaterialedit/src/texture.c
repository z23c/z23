/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool has_reflection(const struct zshader_reflection *reflection, zme_texture_slot slot)
{
    if (reflection->binding_count > ZSHADER_MAX_BINDINGS)
        return false;
    unsigned matches = 0;
    for (size_t i = 0; i < reflection->binding_count; ++i) {
        struct zshader_binding binding = reflection->bindings[i];
        if (binding.set != slot.set || binding.binding != slot.binding)
            continue;
        if (!binding.id || (reflection->bound && binding.id >= reflection->bound))
            return false;
        ++matches;
    }
    return matches == 1;
}

static bool has_descriptor(const struct zshader_layout *layout, zme_texture_slot slot)
{
    for (uint32_t i = 0; i < layout->count; ++i) {
        struct zshader_descriptor descriptor = layout->bindings[i];
        if (descriptor.set == slot.set && descriptor.binding == slot.binding)
            return descriptor.type == (uint32_t)slot.type && descriptor.count == 1 &&
                   (descriptor.stages & ZSHADER_STAGE_FRAG);
    }
    return false;
}

zme_status zme_find_slot(const struct zshader_module *modules, size_t count,
                         zme_texture_slot slot)
{
    if (slot.type != ZSHADER_SAMPLED_IMAGE && slot.type != ZSHADER_COMBINED_IMAGE_SAMPLER)
        return ZME_TYPE;
    struct zshader_layout merged;
    if (!zshader_merge_stages(modules, count, &merged) || !has_descriptor(&merged, slot))
        return ZME_BINDING;
    for (size_t i = 0; i < count; ++i) {
        const struct zshader_module *module = &modules[i];
        if (module->layout.stages == ZSHADER_STAGE_FRAG &&
            module->reflection.execution_model == ZSHADER_FRAGMENT &&
            has_reflection(&module->reflection, slot))
            return ZME_OK;
    }
    return ZME_BINDING;
}
