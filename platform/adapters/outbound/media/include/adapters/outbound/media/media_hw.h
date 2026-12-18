/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Construct the host media probe and name its portable values.
 */
#ifndef ZCL_ADAPTERS_MEDIA_HW_H
#define ZCL_ADAPTERS_MEDIA_HW_H

#include "ports/media_hw_port.h"

struct media_hw_port media_hw_default(void);
const char *media_hw_status_name(enum media_hw_status status);
const char *media_hw_codec_name(enum media_codec codec);
const char *media_hw_direction_name(enum media_direction direction);
const char *media_hw_backend_name(enum media_backend backend);
const char *media_hw_impl_name(enum media_impl_kind kind);
const char *media_hw_evidence_name(enum media_evidence evidence);

#endif
