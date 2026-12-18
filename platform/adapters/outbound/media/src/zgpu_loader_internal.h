/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Share the Linux optional-library capability with the Vulkan adapter.
 */
#ifndef ZCL_ZGPU_LOADER_INTERNAL_H
#define ZCL_ZGPU_LOADER_INTERNAL_H

void *zgpu_linux_loader_open(void **entry);
void zgpu_linux_loader_close(void *library);

#endif
