/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Exercise bounded media capability snapshots and optional live probing.
 */
#include "test/test_core.h"
#include "ports/zgpu_port.h"
#include "../../../platform/adapters/outbound/media/src/media_hw_internal.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__) && !defined(__ANDROID__)
#include <dirent.h>
#endif

static const struct media_hw_capability_row fake_rows[] = {
    {.codec = MEDIA_CODEC_OPUS, .backend = MEDIA_BACKEND_SOFTWARE, .impl_kind = MEDIA_IMPL_SOFTWARE,
        .device_ordinal = MEDIA_DEVICE_UNKNOWN, .sample_rate_hz = 48000},
    {.codec = MEDIA_CODEC_H264, .backend = MEDIA_BACKEND_VAAPI, .impl_kind = MEDIA_IMPL_HARDWARE,
        .device_ordinal = 129, .profile_flags = MEDIA_PROFILE_H264_BASELINE},
    {.codec = MEDIA_CODEC_H264, .backend = MEDIA_BACKEND_VAAPI, .impl_kind = MEDIA_IMPL_HARDWARE,
        .device_ordinal = 128, .profile_flags = MEDIA_PROFILE_H264_HIGH},
    {.codec = MEDIA_CODEC_H264, .backend = MEDIA_BACKEND_VAAPI, .impl_kind = MEDIA_IMPL_HARDWARE,
        .device_ordinal = 128, .profile_flags = MEDIA_PROFILE_H264_HIGH, .max_width = 1920},
    {.codec = MEDIA_CODEC_H264, .backend = MEDIA_BACKEND_VAAPI, .impl_kind = MEDIA_IMPL_HARDWARE,
        .device_ordinal = 128, .profile_flags = MEDIA_PROFILE_H264_BASELINE},
    {.codec = MEDIA_CODEC_H264, .backend = MEDIA_BACKEND_QSV, .impl_kind = MEDIA_IMPL_HARDWARE,
        .device_ordinal = 129, .profile_flags = MEDIA_PROFILE_H264_BASELINE},
    {.codec = MEDIA_CODEC_H264, .direction = MEDIA_DIR_DECODE, .backend = MEDIA_BACKEND_NVDEC,
        .impl_kind = MEDIA_IMPL_HARDWARE, .device_ordinal = 0},
    {.codec = MEDIA_CODEC_AV1, .direction = MEDIA_DIR_DECODE, .backend = MEDIA_BACKEND_VAAPI,
        .impl_kind = MEDIA_IMPL_UNKNOWN, .device_ordinal = 128}
};

struct fake_media {
    enum media_hw_status status;
    unsigned active;
    unsigned probes;
    unsigned owned;
};

static void collect_fake(void *self, struct media_hw_probe *probe)
{
    struct fake_media *fake = self;
    fake->active++;
    fake->probes++;
    if (fake->status == MEDIA_HW_OK) {
        for (size_t i = 0; i < sizeof(fake_rows) / sizeof(*fake_rows); ++i)
            media_hw_add(probe, fake_rows[i]);
    }
    media_hw_record(probe, MEDIA_BACKEND_VAAPI, fake->status, "fake probe",
        fake->status == MEDIA_HW_OK ? 0 : 17);
    fake->active--;
}

static enum media_hw_status probe_fake(void *self, struct media_hw_capability_row *rows,
    size_t capacity, struct media_hw_probe_result *result)
{
    return media_hw_collect(self ? collect_fake : NULL, self, rows, capacity, result);
}

static void destroy_fake(void **self)
{
    if (self && *self) {
        struct fake_media *fake = *self;
        fake->owned--;
        *self = NULL;
    }
}

static struct media_hw_port fake_port(struct fake_media *fake)
{
    fake->owned++;
    return (struct media_hw_port){fake, probe_fake, destroy_fake};
}

static bool ordered_row(const struct media_hw_capability_row *a,
    const struct media_hw_capability_row *b)
{
    if (a->codec != b->codec)
        return a->codec < b->codec;
    if (a->direction != b->direction)
        return a->direction < b->direction;
    if (a->backend != b->backend)
        return a->backend < b->backend;
    if (a->device_ordinal != b->device_ordinal)
        return a->device_ordinal < b->device_ordinal;
    return a->profile_flags <= b->profile_flags;
}

static int test_sorted_snapshot(void)
{
    int failures = 0;
    struct fake_media fake = {0};
    struct media_hw_port port = fake_port(&fake);
    struct media_hw_probe_result result;
    struct media_hw_capability_row rows[sizeof(fake_rows) / sizeof(*fake_rows)];
    struct media_hw_capability_row small[3] = {{0}, {0}, {.max_width = 42}};
    size_t capacity = sizeof(rows) / sizeof(*rows);
    TEST_CASE("media probe keeps a stable sorted prefix and reports complete counts") {
        ASSERT_EQ(port.probe(port.self, rows, capacity, &result), MEDIA_HW_OK);
        ASSERT_EQ(result.total, capacity);
        ASSERT_EQ(result.written, capacity);
        ASSERT(!result.truncated);
        for (size_t i = 1; i < capacity; ++i)
            ASSERT(ordered_row(&rows[i - 1], &rows[i]));
        ASSERT_EQ(rows[0].impl_kind, MEDIA_IMPL_UNKNOWN);
        ASSERT_EQ(rows[0].low_delay, MEDIA_UNKNOWN);
        ASSERT_EQ(rows[0].cbr, MEDIA_UNKNOWN);
        ASSERT_EQ(rows[0].vbr, MEDIA_UNKNOWN);
        ASSERT_EQ(rows[0].max_height, 0);
        ASSERT_EQ(rows[0].max_fps_den, 0);
        ASSERT_EQ(rows[0].surface_import_flags, 0);
        ASSERT_EQ(rows[0].surface_export_flags, 0);
        ASSERT_EQ(rows[1].backend, MEDIA_BACKEND_QSV);
        ASSERT_EQ(rows[1].impl_kind, MEDIA_IMPL_HARDWARE);
        ASSERT_EQ(rows[3].max_width, 0);
        ASSERT_EQ(rows[4].max_width, 1920);
        ASSERT_EQ(rows[capacity - 1].impl_kind, MEDIA_IMPL_SOFTWARE);
        ASSERT_EQ(rows[capacity - 1].sample_rate_hz, 48000);

        ASSERT_EQ(port.probe(port.self, small, 2, &result), MEDIA_HW_PARTIAL);
        ASSERT_EQ(result.total, capacity);
        ASSERT_EQ(result.written, 2);
        ASSERT(result.truncated);
        ASSERT_EQ(small[0].codec, rows[0].codec);
        ASSERT_EQ(small[1].backend, rows[1].backend);
        ASSERT_EQ(small[2].max_width, 42);

        ASSERT_EQ(port.probe(port.self, NULL, 0, &result), MEDIA_HW_PARTIAL);
        ASSERT_EQ(result.total, capacity);
        ASSERT_EQ(result.written, 0);
        ASSERT(result.truncated);
        ASSERT_EQ(fake.active, 0);
        ASSERT_EQ(fake.probes, 3);
        port.destroy(&port.self);
        port.destroy(&port.self);
        ASSERT(port.self == NULL);
        ASSERT_EQ(fake.owned, 0);
    } TEST_END
    port.destroy(&port.self);
    return failures;
}

static void collect_tied_pair(void *self, struct media_hw_probe *probe)
{
    const struct media_hw_capability_row *pair = self;
    media_hw_add(probe, pair[0]);
    media_hw_add(probe, pair[1]);
}

static int test_tied_truncation(void)
{
    int failures = 0;
    struct media_hw_capability_row pair[] = {fake_rows[2], fake_rows[3]};
    struct media_hw_capability_row winner;
    struct media_hw_probe_result result;
    TEST_CASE("media probe keeps the same tied-key row with capacity one in either discovery order") {
        for (size_t order = 0; order < 2; ++order) {
            ASSERT_EQ(media_hw_collect(collect_tied_pair, pair, &winner, 1, &result), MEDIA_HW_PARTIAL);
            ASSERT_EQ(result.total, 2);
            ASSERT_EQ(result.written, 1);
            ASSERT(result.truncated);
            /* The input rows differ only in max_width. */
            ASSERT_EQ(winner.max_width, fake_rows[2].max_width);
            pair[0] = fake_rows[3];
            pair[1] = fake_rows[2];
        }
    } TEST_END
    return failures;
}

static int test_probe_errors(void)
{
    int failures = 0;
    struct fake_media fake = {0};
    struct media_hw_port port = fake_port(&fake);
    struct media_hw_probe_result result = {.total = 99, .truncated = true};
    const enum media_hw_status outcomes[] = {
        MEDIA_HW_UNAVAILABLE, MEDIA_HW_PERMISSION_DENIED, MEDIA_HW_BUSY,
        MEDIA_HW_UNSUPPORTED, MEDIA_HW_ERR
    };
    TEST_CASE("invalid arguments bypass the backend and native refusals survive the port") {
        ASSERT_EQ(port.probe(port.self, NULL, 1, &result), MEDIA_HW_INVALID_ARG);
        ASSERT_EQ(result.total, 0);
        ASSERT(!result.truncated);
        ASSERT_EQ(port.probe(port.self, NULL, 0, NULL), MEDIA_HW_INVALID_ARG);
        ASSERT_EQ(fake.probes, 0);
        for (size_t i = 0; i < sizeof(outcomes) / sizeof(*outcomes); ++i) {
            fake.status = outcomes[i];
            ASSERT_EQ(port.probe(port.self, NULL, 0, &result), outcomes[i]);
            ASSERT_EQ(result.written, 0);
            ASSERT_EQ(result.total, 0);
            ASSERT(!result.truncated);
            ASSERT_EQ(result.backends[MEDIA_BACKEND_VAAPI].status, outcomes[i]);
            ASSERT_EQ(result.backends[MEDIA_BACKEND_VAAPI].native_error, 17);
            ASSERT_EQ(fake.active, 0);
        }
        port.destroy(&port.self);
        ASSERT_EQ(port.probe(port.self, NULL, 0, &result), MEDIA_HW_INVALID_ARG);
        ASSERT_EQ(fake.owned, 0);
    } TEST_END
    port.destroy(&port.self);
    return failures;
}

#if defined(__linux__) && !defined(__ANDROID__)
static int open_fd_count(void)
{
    DIR *dir = opendir("/proc/self/fd");
    if (!dir)
        return -1;
    int count = 0;
    const struct dirent *entry;
    while ((entry = readdir(dir)))
        if (entry->d_name[0] != '.')
            ++count;
    (void)closedir(dir);
    return count;
}
#endif

static void print_probe(enum media_hw_status status, const struct media_hw_probe_result *result,
    const struct media_hw_capability_row *rows)
{
    printf("media_hw live: %s written=%zu total=%zu truncated=%d\n", media_hw_status_name(status),
        result->written, result->total, result->truncated);
    for (size_t i = 0; i < MEDIA_BACKEND_COUNT; ++i) {
        const struct media_hw_diagnostic *diag = &result->backends[i];
        if (diag->operation)
            printf("  %s %s native=%" PRId64 " (%s)\n", media_hw_backend_name((enum media_backend)i),
                media_hw_status_name(diag->status), diag->native_error, diag->operation);
    }
    for (size_t i = 0; i < result->written; ++i) {
        const struct media_hw_capability_row *row = &rows[i];
        printf("  %s %s %s %s %s device=%" PRIu32 " profile=0x%" PRIx32
            " pixels=0x%" PRIx32 " depth=0x%" PRIx32 " max=%" PRIu32 "x%" PRIu32
            " fps=%" PRIu32 "/%" PRIu32 " rate=%" PRIu32 " channels=%" PRIu32
            " low_delay=%d cbr=%d vbr=%d surface_in=0x%" PRIx32 " surface_out=0x%" PRIx32
            " status=%s native=%" PRId64 "\n",
            media_hw_codec_name(row->codec), media_hw_direction_name(row->direction),
            media_hw_backend_name(row->backend), media_hw_impl_name(row->impl_kind),
            media_hw_evidence_name(row->evidence), row->device_ordinal, row->profile_flags,
            row->pixel_format_flags, row->bit_depth_mask, row->max_width, row->max_height,
            row->max_fps_num, row->max_fps_den, row->sample_rate_hz, row->max_channels,
            row->low_delay, row->cbr, row->vbr, row->surface_import_flags, row->surface_export_flags,
            media_hw_status_name(row->diagnostic_status), row->native_error);
    }
}

static bool host_status_has_evidence(enum media_hw_status status)
{
    switch (status) {
    case MEDIA_HW_OK:
    case MEDIA_HW_PARTIAL:
    case MEDIA_HW_UNAVAILABLE:
    case MEDIA_HW_PERMISSION_DENIED:
    case MEDIA_HW_BUSY:
    case MEDIA_HW_UNSUPPORTED:
        return true;
    default:
        return false;
    }
}

static int test_host_probe(void)
{
    int failures = 0;
    struct media_hw_port port = media_hw_default();
    struct media_hw_probe_result result;
    struct media_hw_capability_row rows[32];
    const char *mode = getenv("Z23_TEST_MEDIA_HW_LIVE");
    bool live = mode && !strcmp(mode, "1");
    TEST_CASE("default host media probe returns bounded, truthful rows and closes its resources") {
#if defined(__linux__) && !defined(__ANDROID__)
        int before = open_fd_count();
#endif
        enum media_hw_status status = port.probe(port.self, rows, sizeof(rows) / sizeof(*rows), &result);
        struct media_hw_probe_result count;
        enum media_hw_status count_status = MEDIA_HW_OK;
        if (live)
            count_status = port.probe(port.self, NULL, 0, &count);
        port.destroy(&port.self);
#if defined(__linux__) && !defined(__ANDROID__)
        if (before >= 0)
            ASSERT_EQ(open_fd_count(), before);
#endif
        ASSERT(host_status_has_evidence(status));
        ASSERT(port.self == NULL);
        ASSERT(result.written <= sizeof(rows) / sizeof(*rows));
        ASSERT(result.written <= result.total);
        ASSERT_EQ(result.truncated, result.written < result.total);
        if (live) {
            print_probe(status, &result, rows);
            ASSERT_EQ(count.written, 0);
            ASSERT_EQ(count.truncated, count.total > 0);
            ASSERT(host_status_has_evidence(count_status));
            ASSERT(!count.truncated || count_status == MEDIA_HW_PARTIAL);
        }
        for (size_t i = 0; i < result.written; ++i) {
            if (i)
                ASSERT(ordered_row(&rows[i - 1], &rows[i]));
            if (rows[i].backend == MEDIA_BACKEND_SOFTWARE)
                ASSERT_EQ(rows[i].impl_kind, MEDIA_IMPL_SOFTWARE);
            if (rows[i].codec == MEDIA_CODEC_OPUS) {
                ASSERT_EQ(rows[i].max_width, 0);
                ASSERT_EQ(rows[i].max_height, 0);
                ASSERT_EQ(rows[i].bit_depth_mask, 0);
            }
            if (rows[i].surface_import_flags || rows[i].surface_export_flags)
                ASSERT_EQ(rows[i].evidence, MEDIA_EVIDENCE_VERIFIED);
        }
    } TEST_END
    return failures;
}

static int test_gpu_probe_arguments(void)
{
    int failures = 0;
    TEST_CASE("Vulkan port rejects invalid output arguments without writing a row") {
        struct zgpu_adapter_info row = {.vendor_id = UINT32_MAX};
        size_t count = 99;
        ASSERT_EQ(zgpu_port_probe(&row, 0, &count), ZGPU_PROBE_INVALID);
        ASSERT_EQ(count, 0);
        ASSERT_EQ(row.vendor_id, UINT32_MAX);
        count = 99;
        ASSERT_EQ(zgpu_port_probe(NULL, 1, &count), ZGPU_PROBE_INVALID);
        ASSERT_EQ(count, 0);
        ASSERT_EQ(zgpu_port_probe(&row, 1, NULL), ZGPU_PROBE_INVALID);
        ASSERT_EQ(row.vendor_id, UINT32_MAX);
        ASSERT_EQ(zgpu_port_qualify_compute(0, NULL), ZGPU_PROBE_INVALID);
    } TEST_END
    return failures;
}

static bool gpu_has_qualified_api(const struct zgpu_adapter_info *row)
{
    return row->supports_compute && row->api_version >> 29 == 0 &&
        row->api_version >= ((1U << 22) | (1U << 12));
}

static int test_gpu_probe_capacity(void)
{
    int failures = 0;
    TEST_CASE("Vulkan counts only rows written when capacity is limited") {
        struct zgpu_adapter_info rows[2] = {{0}, {.vendor_id = UINT32_MAX}};
        size_t count = 99;
        int status = zgpu_port_probe(rows, 1, &count);
        if (status == ZGPU_PROBE_UNAVAILABLE) {
            ASSERT_EQ(count, 0);
        } else {
            ASSERT(status == ZGPU_PROBE_OK || status == ZGPU_PROBE_PARTIAL);
            ASSERT_EQ(count, 1);
            ASSERT_EQ(rows[0].evidence, ZGPU_EVIDENCE_ENUMERATED);
        }
        ASSERT_EQ(rows[1].vendor_id, UINT32_MAX);
    } TEST_END
    return failures;
}

static int test_gpu_probe_live(void)
{
    int failures = 0;
    TEST_CASE("Vulkan adapters provide bounded enumeration and bit-exact live compute") {
#if defined(__linux__) && !defined(__ANDROID__)
        int before = open_fd_count();
#endif
        struct zgpu_adapter_info rows[256];
        size_t count;
        int status = zgpu_port_probe(rows, sizeof(rows) / sizeof(*rows), &count);
        if (status == ZGPU_PROBE_UNAVAILABLE) {
            ASSERT_EQ(count, 0);
            puts("zgpu live: skipped (no usable Vulkan 1.1 loader or ICD)");
        } else {
            ASSERT_EQ(status, ZGPU_PROBE_OK);
            ASSERT(count > 0 && count <= sizeof(rows) / sizeof(*rows));
        }
        for (size_t i = 0; i < count; ++i) {
            const struct zgpu_adapter_info *row = &rows[i];
            ASSERT(row->device_name[sizeof(row->device_name) - 1] == '\0');
            ASSERT(row->device_name[0] != '\0');
            for (const char *ch = row->device_name; *ch; ++ch)
                ASSERT(*ch >= 32 && *ch <= 126);
            ASSERT_EQ(row->evidence, ZGPU_EVIDENCE_ENUMERATED);
            uint64_t elapsed = UINT64_MAX;
            int verdict = zgpu_port_qualify_compute(i, &elapsed);
            printf("zgpu live [%zu] %s vendor=%04x device=%04x type=%d Vulkan=%u.%u.%u "
                "device_local=%" PRIu64 " max_workgroup_x=%u compute=%d status=%d "
                "evidence=%s elapsed_us=%" PRIu64 "\n",
                i, row->device_name, row->vendor_id, row->device_id, row->device_type,
                (row->api_version >> 22) & 127, (row->api_version >> 12) & 1023,
                row->api_version & 4095, row->vram_bytes, row->max_workgroup_x,
                row->supports_compute, verdict,
                verdict == ZGPU_PROBE_OK ? "COMPUTE_VERIFIED" : "ENUMERATED", elapsed);
            if (gpu_has_qualified_api(row)) {
                ASSERT_EQ(verdict, ZGPU_PROBE_OK);
                ASSERT(elapsed < UINT64_MAX);
            } else {
                ASSERT_EQ(verdict, ZGPU_PROBE_UNSUPPORTED);
                ASSERT_EQ(elapsed, 0);
            }
        }
        if (count) {
            uint64_t elapsed = UINT64_MAX;
            ASSERT_EQ(zgpu_port_qualify_compute(SIZE_MAX, &elapsed), ZGPU_PROBE_INVALID);
            ASSERT_EQ(elapsed, 0);
        }
#if defined(__linux__) && !defined(__ANDROID__)
        if (before >= 0)
            ASSERT_EQ(open_fd_count(), before);
#endif
    } TEST_END
    return failures;
}

int test_media_hw_port(void)
{
    int failures = test_sorted_snapshot();
    failures += test_tied_truncation();
    failures += test_probe_errors();
    failures += test_host_probe();
    failures += test_gpu_probe_arguments();
    failures += test_gpu_probe_capacity();
    failures += test_gpu_probe_live();
    return failures;
}
