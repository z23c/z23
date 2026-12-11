/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Share bounded, sorted result collection across native media probes.
 */
#ifndef ZCL_ADAPTERS_MEDIA_HW_INTERNAL_H
#define ZCL_ADAPTERS_MEDIA_HW_INTERNAL_H

#include "adapters/outbound/media/media_hw.h"

struct media_hw_probe {
    struct media_hw_capability_row *rows;
    size_t capacity;
    struct media_hw_probe_result *result;
};

typedef void (*media_hw_collect_fn)(void *self, struct media_hw_probe *probe);

enum media_hw_status media_hw_collect(media_hw_collect_fn collect, void *self,
    struct media_hw_capability_row *rows, size_t capacity,
    struct media_hw_probe_result *result);
void media_hw_add(struct media_hw_probe *probe, struct media_hw_capability_row row);
void media_hw_record(struct media_hw_probe *probe, enum media_backend backend,
    enum media_hw_status status, const char *operation, int64_t native_error);

void media_hw_linux(void *self, struct media_hw_probe *probe);
void media_hw_macos(void *self, struct media_hw_probe *probe);
void *media_hw_windows_retain(void);
void media_hw_windows_destroy(void **self);
#ifdef ZCL_TESTING
void media_hw_windows_lifecycle_counts(uint64_t *starts, uint64_t *shutdowns);
#endif
void media_hw_windows(void *self, struct media_hw_probe *probe);
void media_hw_android(void *self, struct media_hw_probe *probe);

#endif
