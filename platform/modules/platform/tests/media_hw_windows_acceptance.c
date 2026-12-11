/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Qualify Media Foundation snapshots, COM apartments and shared runtime lifetime.
 */
#include "adapters/outbound/media/media_hw.h"
#include "media_hw_internal.h"

#include <windows.h>
#include <objbase.h>

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum { ROW_CAPACITY = 32, REPEAT_PROBES = 5 };

struct snapshot {
    struct media_hw_capability_row rows[ROW_CAPACITY];
    struct media_hw_probe_result result;
    enum media_hw_status status;
    double ms;
};

static bool fail(const char *reason)
{
    fprintf(stderr, "media_hw acceptance: %s\n", reason); // obs-ok:acceptance-failure-exits-synchronously
    return false;
}

static bool take_snapshot(const struct media_hw_port *port, struct snapshot *sample,
    size_t capacity)
{
    LARGE_INTEGER frequency, before, after;
    if (!QueryPerformanceFrequency(&frequency) || !QueryPerformanceCounter(&before))
        return fail("read probe timer");
    sample->status = port->probe(port->self, capacity ? sample->rows : NULL,
        capacity, &sample->result);
    if (!QueryPerformanceCounter(&after))
        return fail("read probe timer after snapshot");
    sample->ms = 1000.0 * (double)(after.QuadPart - before.QuadPart) / (double)frequency.QuadPart;
    return true;
}

static void print_snapshot(const struct snapshot *sample)
{
    printf("uninitialized: %.3f ms, %s, %zu/%zu rows, truncated=%d\n",
        sample->ms, media_hw_status_name(sample->status), sample->result.written,
        sample->result.total, sample->result.truncated);
    for (size_t i = 0; i < MEDIA_BACKEND_COUNT; ++i) {
        const struct media_hw_diagnostic *diag = &sample->result.backends[i];
        printf("  backend %s: %s, native=%" PRId64 ", %s\n",
            media_hw_backend_name((enum media_backend)i),
            diag->operation ? media_hw_status_name(diag->status) : "unprobed",
            diag->native_error, diag->operation ? diag->operation : "none");
    }
    for (size_t i = 0; i < sample->result.written; ++i) {
        const struct media_hw_capability_row *row = &sample->rows[i];
        printf("  %s %s %s %s %s, device=%" PRIu32 ", profile=0x%" PRIx32 "\n",
            media_hw_codec_name(row->codec), media_hw_direction_name(row->direction),
            media_hw_backend_name(row->backend), media_hw_impl_name(row->impl_kind),
            media_hw_evidence_name(row->evidence), row->device_ordinal, row->profile_flags);
    }
}

static unsigned row_key(const struct media_hw_capability_row *row)
{
    /* Windows emits at most one row per codec, direction and backend. */
    return ((unsigned)row->codec * 2u + (unsigned)row->direction) * MEDIA_BACKEND_COUNT +
        (unsigned)row->backend;
}

static bool valid_rows(const struct snapshot *sample)
{
    if (sample->result.written > ROW_CAPACITY || sample->result.written != sample->result.total ||
        sample->result.truncated)
        return fail("full snapshot exceeded its capacity");
    for (size_t i = 0; i < sample->result.written; ++i) {
        const struct media_hw_capability_row *row = &sample->rows[i];
        if ((unsigned)row->codec > MEDIA_CODEC_OPUS || (unsigned)row->direction > MEDIA_DIR_DECODE ||
            (unsigned)row->backend >= MEDIA_BACKEND_COUNT ||
            (unsigned)row->impl_kind > MEDIA_IMPL_SOFTWARE)
            return fail("invalid row enum");
        if (i && row_key(&sample->rows[i - 1]) >= row_key(row))
            return fail("codec rows are out of order or duplicated");
    }
    return true;
}

static bool valid_baseline(const struct snapshot *sample)
{
    const struct media_hw_diagnostic *mf = &sample->result.backends[MEDIA_BACKEND_MEDIA_FOUNDATION];
    const struct media_hw_diagnostic *software = &sample->result.backends[MEDIA_BACKEND_SOFTWARE];
    if ((unsigned)sample->status > MEDIA_HW_UNSUPPORTED || !mf->operation ||
        (mf->status != MEDIA_HW_OK && (!software->operation || software->status != MEDIA_HW_OK)))
        return fail("missing or failed Media Foundation probe");
    if (sample->result.total < 2)
        return fail("expected at least two codec rows from Media Foundation");
    return valid_rows(sample);
}

static bool same_codec_limits(const struct media_hw_capability_row *a,
    const struct media_hw_capability_row *b)
{
    return a->profile_flags == b->profile_flags &&
        a->pixel_format_flags == b->pixel_format_flags && a->bit_depth_mask == b->bit_depth_mask &&
        a->max_width == b->max_width && a->max_height == b->max_height &&
        a->max_fps_num == b->max_fps_num && a->max_fps_den == b->max_fps_den &&
        a->sample_rate_hz == b->sample_rate_hz && a->max_channels == b->max_channels;
}

static bool same_row(const struct media_hw_capability_row *a,
    const struct media_hw_capability_row *b)
{
    return a->codec == b->codec && a->direction == b->direction && a->backend == b->backend &&
        a->impl_kind == b->impl_kind && a->evidence == b->evidence &&
        a->device_ordinal == b->device_ordinal && same_codec_limits(a, b) &&
        a->low_delay == b->low_delay && a->cbr == b->cbr && a->vbr == b->vbr &&
        a->surface_import_flags == b->surface_import_flags &&
        a->surface_export_flags == b->surface_export_flags &&
        a->native_error == b->native_error && a->diagnostic_status == b->diagnostic_status;
}

static bool same_backends(const struct media_hw_probe_result *a,
    const struct media_hw_probe_result *b)
{
    for (size_t i = 0; i < MEDIA_BACKEND_COUNT; ++i) {
        const struct media_hw_diagnostic *x = &a->backends[i];
        const struct media_hw_diagnostic *y = &b->backends[i];
        if (x->status != y->status || x->native_error != y->native_error)
            return false;
        if ((x->operation == NULL) != (y->operation == NULL))
            return false;
        if (x->operation && strcmp(x->operation, y->operation) != 0)
            return false;
    }
    return true;
}

static bool same_snapshot(const struct snapshot *expected, const struct snapshot *actual)
{
    if (actual->status != expected->status || actual->result.written != expected->result.written ||
        actual->result.total != expected->result.total ||
        actual->result.truncated != expected->result.truncated)
        return fail("probe status or row counts changed");
    if (!same_backends(&actual->result, &expected->result))
        return fail("backend diagnostics changed");
    for (size_t i = 0; i < actual->result.written; ++i) {
        if (!same_row(&actual->rows[i], &expected->rows[i]))
            return fail("codec row fields changed");
    }
    return true;
}

static bool check_small_capacity(const struct media_hw_port *port, const struct snapshot *full)
{
    const size_t capacity = 1;
    struct snapshot small;
    if (!take_snapshot(port, &small, capacity))
        return false;
    if (small.result.total != full->result.total || small.result.written != capacity ||
        !small.result.truncated)
        return fail("incorrect truncation or row counts with small capacity");
    if (small.status != MEDIA_HW_PARTIAL)
        return fail("truncated snapshot did not return partial");
    if (!same_backends(&full->result, &small.result) ||
        !same_row(&full->rows[0], &small.rows[0]))
        return fail("capacity changed backend diagnostics or the first row");
    printf("capacity %zu: %.3f ms, %s, %zu/%zu rows, truncated=%d\n", capacity, small.ms,
        media_hw_status_name(small.status), small.result.written, small.result.total, small.result.truncated);
    return true;
}

static bool uninitialized(void)
{
    APTTYPE type;
    APTTYPEQUALIFIER qualifier;
    HRESULT hr = CoGetApartmentType(&type, &qualifier);
    return hr == CO_E_NOTINITIALIZED ||
        (hr == S_OK && type == APTTYPE_MTA && qualifier == APTTYPEQUALIFIER_IMPLICIT_MTA);
}

static bool check_apartment(DWORD flags)
{
    APTTYPE type;
    APTTYPEQUALIFIER qualifier;
    if (CoGetApartmentType(&type, &qualifier) != S_OK)
        return fail("probe uninitialized the caller's COM apartment");
    if (flags == COINIT_MULTITHREADED)
        return (type == APTTYPE_MTA && qualifier != APTTYPEQUALIFIER_IMPLICIT_MTA) ||
            fail("probe changed the caller's MTA");
    return (type == APTTYPE_STA || type == APTTYPE_MAINSTA) ||
        fail("probe changed the caller's STA");
}

static bool check_handle_delta(DWORD before, const char *name)
{
    DWORD after;
    if (!GetProcessHandleCount(GetCurrentProcess(), &after))
        return fail("read process handles after warm probes");
    int64_t delta = (int64_t)after - before;
    printf("%s handle delta = %" PRId64 " (%lu -> %lu)\n", name, delta,
        (unsigned long)before, (unsigned long)after);
    return delta == 0 || fail("process handle count changed during warm probes");
}

static bool repeat_probes(const struct media_hw_port *port, const struct snapshot *expected,
    DWORD flags, const char *name)
{
    struct snapshot sample;
    if (!take_snapshot(port, &sample, ROW_CAPACITY) || !same_snapshot(expected, &sample))
        return false;
    printf("%s warm-up: %.3f ms\n", name, sample.ms);
    DWORD before;
    if (!GetProcessHandleCount(GetCurrentProcess(), &before))
        return fail("read process handles before repeated probes");

    for (unsigned i = 0; i < REPEAT_PROBES; ++i) {
        if (!take_snapshot(port, &sample, ROW_CAPACITY) || !same_snapshot(expected, &sample) ||
            !check_apartment(flags))
            return false;
        printf("%s probe %u: %.3f ms\n", name, i + 1, sample.ms);
    }

    return check_handle_delta(before, name);
}

static bool run_apartment(const struct media_hw_port *port, const struct snapshot *expected,
    DWORD flags, const char *name)
{
    HRESULT hr = CoInitializeEx(NULL, flags);
    if (hr != S_OK) {
        if (SUCCEEDED(hr))
            CoUninitialize();
        return fail("expected a fresh COM apartment for the acceptance caller");
    }
    bool ok = repeat_probes(port, expected, flags, name);
    CoUninitialize();
    return ok && (uninitialized() || fail("probe left the caller's COM apartment initialized"));
}

static bool check_closed_port(struct media_hw_port *port)
{
    port->destroy(&port->self);
    if (port->self)
        return fail("destroy did not clear the port");

    struct media_hw_probe_result result = {0};
    enum media_hw_status status = port->probe(port->self, NULL, 0, &result);
    const struct media_hw_diagnostic *mf = &result.backends[MEDIA_BACKEND_MEDIA_FOUNDATION];
    if (status != MEDIA_HW_ERR || mf->status != MEDIA_HW_ERR || !mf->operation ||
        strcmp(mf->operation, "closed media port") != 0)
        return fail("closed port did not report MEDIA_HW_ERR (closed media port)");
    return true;
}

static bool check_owner_snapshot(const struct media_hw_port *port, const struct snapshot *baseline)
{
    struct snapshot sample;
    return take_snapshot(port, &sample, ROW_CAPACITY) && same_snapshot(baseline, &sample);
}

static bool check_lifecycle(uint64_t expected_starts, uint64_t expected_shutdowns, const char *stage)
{
    uint64_t starts = 0, shutdowns = 0;
    media_hw_windows_lifecycle_counts(&starts, &shutdowns);
    if (starts == expected_starts && shutdowns == expected_shutdowns)
        return true;
    fprintf(stderr, "media_hw acceptance: %s expected starts=%llu shutdowns=%llu, got %llu/%llu\n",
        stage, (unsigned long long)expected_starts, (unsigned long long)expected_shutdowns,
        (unsigned long long)starts, (unsigned long long)shutdowns);
    return false;
}

static bool check_last_owner_restart(struct media_hw_port *port_b, const struct snapshot *baseline)
{
    /* Last-owner MFShutdown can retain Windows thread-pool handles across restarts. */
    port_b->destroy(&port_b->self);
    if (port_b->self)
        return fail("destroy did not clear the last owner");
    if (!check_lifecycle(1, 1, "after closing last owner"))
        return false;

    struct media_hw_port port_c = media_hw_default();
    bool ok = check_owner_snapshot(&port_c, baseline) &&
        check_lifecycle(2, 1, "after fresh owner restart");
    port_c.destroy(&port_c.self);
    if (port_c.self)
        return fail("destroy did not clear the fresh owner");
    return ok && check_lifecycle(2, 2, "after closing fresh owner");
}

static bool check_shared_runtime(struct media_hw_port *port_a, const struct snapshot *baseline)
{
    DWORD before;
    if (!GetProcessHandleCount(GetCurrentProcess(), &before))
        return fail("read process handles before shared runtime checks");

    struct media_hw_port port_b = media_hw_default();
    bool ok = check_lifecycle(1, 0, "after initial probe") &&
        check_owner_snapshot(port_a, baseline) && check_closed_port(port_a) &&
        check_lifecycle(1, 0, "after closing first of two owners") &&
        check_owner_snapshot(&port_b, baseline);
    if (ok)
        ok = run_apartment(&port_b, baseline, COINIT_MULTITHREADED, "MTA") &&
            run_apartment(&port_b, baseline, COINIT_APARTMENTTHREADED, "STA") &&
            check_lifecycle(1, 0, "after warm probes on surviving owner") &&
            check_handle_delta(before, "combined warm");
    if (!ok) {
        port_b.destroy(&port_b.self);
        return false;
    }
    return check_last_owner_restart(&port_b, baseline);
}

int main(void)
{
    if (!uninitialized()) {
        fail("expected an uninitialized main thread");
        return 1;
    }
    struct media_hw_port port_a = media_hw_default();
    struct snapshot baseline;
    bool ok = take_snapshot(&port_a, &baseline, ROW_CAPACITY) && valid_baseline(&baseline);
    if (ok) {
        print_snapshot(&baseline);
        ok = (uninitialized() || fail("direct probe left COM initialized")) &&
            check_small_capacity(&port_a, &baseline) && check_shared_runtime(&port_a, &baseline);
    }
    port_a.destroy(&port_a.self);
    if (port_a.self)
        ok = fail("destroy did not clear the port");
    port_a.destroy(&port_a.self);
    if (!ok)
        return 1;
    puts("media_hw acceptance: PASS");
    return 0;
}
