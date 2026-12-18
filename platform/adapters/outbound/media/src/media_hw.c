/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Dispatch the native media probe and bound and order its output.
 */
#include "media_hw_internal.h"

static bool precedes(const struct media_hw_capability_row *a,
    const struct media_hw_capability_row *b)
{
#define COMPARE_FIELD(field) do { \
    if (a->field != b->field) \
        return a->field < b->field; \
} while (0)
    COMPARE_FIELD(codec);
    COMPARE_FIELD(direction);
    COMPARE_FIELD(backend);
    COMPARE_FIELD(device_ordinal);
    COMPARE_FIELD(profile_flags);
    COMPARE_FIELD(impl_kind);
    COMPARE_FIELD(evidence);
    COMPARE_FIELD(pixel_format_flags);
    COMPARE_FIELD(bit_depth_mask);
    COMPARE_FIELD(max_width);
    COMPARE_FIELD(max_height);
    COMPARE_FIELD(max_fps_num);
    COMPARE_FIELD(max_fps_den);
    COMPARE_FIELD(sample_rate_hz);
    COMPARE_FIELD(max_channels);
    COMPARE_FIELD(low_delay);
    COMPARE_FIELD(cbr);
    COMPARE_FIELD(vbr);
    COMPARE_FIELD(surface_import_flags);
    COMPARE_FIELD(surface_export_flags);
    COMPARE_FIELD(native_error);
    COMPARE_FIELD(diagnostic_status);
#undef COMPARE_FIELD
    return false;
}

void media_hw_add(struct media_hw_probe *probe, struct media_hw_capability_row row)
{
    struct media_hw_probe_result *result = probe->result;
    ++result->total;
    if (!probe->capacity)
        return;

    size_t pos = result->written;
    if (pos == probe->capacity) {
        if (!precedes(&row, &probe->rows[pos - 1]))
            return;
        --pos;
    } else {
        ++result->written;
    }
    while (pos && precedes(&row, &probe->rows[pos - 1])) {
        probe->rows[pos] = probe->rows[pos - 1];
        --pos;
    }
    probe->rows[pos] = row;
}

static unsigned status_priority(enum media_hw_status status)
{
    switch (status) {
    case MEDIA_HW_ERR: return 6;
    case MEDIA_HW_PERMISSION_DENIED: return 5;
    case MEDIA_HW_BUSY: return 4;
    case MEDIA_HW_PARTIAL: return 3;
    case MEDIA_HW_UNAVAILABLE: return 2;
    case MEDIA_HW_UNSUPPORTED: return 1;
    default: return 0;
    }
}

void media_hw_record(struct media_hw_probe *probe, enum media_backend backend,
    enum media_hw_status status, const char *operation, int64_t native_error)
{
    struct media_hw_diagnostic *previous = &probe->result->backends[backend];
    if (!previous->operation || status_priority(status) > status_priority(previous->status))
        *previous = (struct media_hw_diagnostic){status, native_error, operation};
}

enum media_hw_status media_hw_collect(media_hw_collect_fn collect, void *self,
    struct media_hw_capability_row *rows, size_t capacity,
    struct media_hw_probe_result *result)
{
    if (!result)
        return MEDIA_HW_INVALID_ARG;
    *result = (struct media_hw_probe_result){0};
    if (!collect || (!rows && capacity) || capacity > SIZE_MAX / sizeof(*rows))
        return MEDIA_HW_INVALID_ARG;

    struct media_hw_probe probe = {rows, capacity, result};
    collect(self, &probe);
    result->truncated = result->written < result->total;
    enum media_hw_status status = MEDIA_HW_OK;
    for (size_t i = 0; i < MEDIA_BACKEND_COUNT; ++i) {
        if (status_priority(result->backends[i].status) > status_priority(status))
            status = result->backends[i].status;
    }
    if (result->total)
        return result->truncated || status != MEDIA_HW_OK ? MEDIA_HW_PARTIAL : MEDIA_HW_OK;
    return status == MEDIA_HW_OK ? MEDIA_HW_UNAVAILABLE : status;
}

#if !defined(__linux__) && !defined(__ANDROID__) && !defined(__APPLE__) && !defined(_WIN32)
static void unsupported_host(void *self, struct media_hw_probe *probe)
{
    (void)self;
    (void)probe;
}
#endif

static enum media_hw_status probe_host(void *self, struct media_hw_capability_row *rows,
    size_t capacity, struct media_hw_probe_result *result)
{
#if defined(__ANDROID__)
    media_hw_collect_fn collect = media_hw_android;
#elif defined(__linux__)
    media_hw_collect_fn collect = media_hw_linux;
#elif defined(__APPLE__)
    media_hw_collect_fn collect = media_hw_macos;
#elif defined(_WIN32)
    media_hw_collect_fn collect = media_hw_windows;
#else
    media_hw_collect_fn collect = unsupported_host;
#endif
    return media_hw_collect(collect, self, rows, capacity, result);
}

#ifndef _WIN32
static void destroy_host(void **self)
{
    if (self)
        *self = NULL;
}
#endif

struct media_hw_port media_hw_default(void)
{
#ifdef _WIN32
    return (struct media_hw_port){.self = media_hw_windows_retain(), .probe = probe_host,
        .destroy = media_hw_windows_destroy};
#else
    return (struct media_hw_port){.probe = probe_host, .destroy = destroy_host};
#endif
}

#define MEDIA_HW_NAME(value, ...) \
    static const char *const names[] = {__VA_ARGS__}; \
    return (unsigned)(value) < sizeof(names) / sizeof(*names) ? names[value] : "unknown"

const char *media_hw_status_name(enum media_hw_status status)
{
    MEDIA_HW_NAME(status, "ok", "partial", "unavailable", "permission_denied",
        "busy", "unsupported", "invalid_arg", "error");
}

const char *media_hw_codec_name(enum media_codec codec)
{
    MEDIA_HW_NAME(codec, "av1", "h264", "opus");
}

const char *media_hw_direction_name(enum media_direction direction)
{
    MEDIA_HW_NAME(direction, "encode", "decode");
}

const char *media_hw_backend_name(enum media_backend backend)
{
    MEDIA_HW_NAME(backend, "nvenc", "nvdec", "qsv", "amf", "vaapi", "videotoolbox",
        "mediacodec", "media_foundation", "software");
}

const char *media_hw_impl_name(enum media_impl_kind kind)
{
    MEDIA_HW_NAME(kind, "unknown", "hardware", "software");
}

const char *media_hw_evidence_name(enum media_evidence evidence)
{
    MEDIA_HW_NAME(evidence, "enumerated", "configured", "verified");
}
