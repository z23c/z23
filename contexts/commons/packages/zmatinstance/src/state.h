/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMI_STATE_H
#define ZMI_STATE_H

#include "zmatinstance/zmatinstance.h"

#define ZMI_NONE UINT32_MAX
#define ZMI_TMP_TAG UINT8_C(0x71)
#define ZMI_INST_TAG UINT8_C(0x72)

void zmi_copy_field(void *to, const void *from, uint16_t property);
void *zmi_field(zmi_resolved *state, uint16_t property);
const void *zmi_read_field(const zmi_resolved *state, uint16_t property);
uint16_t zmi_changed_fields(const zmi_resolved *a, const zmi_resolved *b, uint16_t mask);

#endif
