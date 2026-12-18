/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: verify synthetic and live Win32 CPU topology, affinity, and HighQoS. */

#include "base/safe_alloc.h"
#include "json/json.h"
#include "platform/logical_cpu.h"
#include "util/cpu_topology.h"

#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#define REQUIRE(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL: %s (Win32 error %lu)\n", #condition, GetLastError()); \
        return false; \
    } \
} while (0)

_Static_assert(offsetof(PROCESSOR_RELATIONSHIP, Flags) == 0 &&
               offsetof(PROCESSOR_RELATIONSHIP, GroupCount) == 22,
               "Win32 processor relationship prefix changed");

enum {
    WINDOWS_RELATION_NUMA_NODE_EX = 6,
    RECORD_HEADER = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Processor),
    CORE_MASKS = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Processor.GroupMask),
    CACHE_MASKS = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Cache.GroupMask),
    NUMA_MASKS = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, NumaNode.GroupMask),
    GROUP_INFO = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Group.GroupInfo),
};

struct windows_fixture {
    alignas(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX) BYTE bytes[1024];
    size_t used;
};

static bool append_record(struct windows_fixture *fixture,
                          SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX row,
                          size_t prefix, const void *items, size_t item_bytes)
{
    size_t size = prefix + item_bytes;
    REQUIRE(size <= sizeof(fixture->bytes) - fixture->used);
    row.Size = (DWORD)size;
    memcpy(fixture->bytes + fixture->used, &row, prefix);
    if (item_bytes > 0)
        memcpy(fixture->bytes + fixture->used + prefix, items, item_bytes);
    fixture->used += size;
    return true;
}

static bool append_core(struct windows_fixture *fixture, uint8_t eff_class,
                        GROUP_AFFINITY mask)
{
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX row = {
        .Relationship = RelationProcessorCore,
        .Processor = {
            .Flags = (mask.Mask & (mask.Mask - 1)) != 0 ? LTP_PC_SMT : 0,
            .GroupCount = 1,
        },
    };
    uint8_t *raw = (uint8_t *)&row.Processor;
    raw[1] = eff_class;
    return append_record(fixture, row, CORE_MASKS, &mask, sizeof(mask));
}

static bool append_groups(struct windows_fixture *fixture, WORD count)
{
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX row = {
        .Relationship = RelationGroup,
        .Group = {.MaximumGroupCount = count, .ActiveGroupCount = count},
    };
    const PROCESSOR_GROUP_INFO groups[] = {
        {.MaximumProcessorCount = 64, .ActiveProcessorCount = 4, .ActiveProcessorMask = 15},
        {.MaximumProcessorCount = 64, .ActiveProcessorCount = 3, .ActiveProcessorMask = 7},
    };
    return append_record(fixture, row, GROUP_INFO, groups, count * sizeof(groups[0]));
}

static void set_affinity_count(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *row,
                               size_t masks, WORD count)
{
    memcpy((BYTE *)row + masks - sizeof(count), &count, sizeof(count));
}

static bool append_hybrid_details(struct windows_fixture *fixture)
{
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX numa = {.Relationship = RelationNumaNode};
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX cache = {.Relationship = RelationCache};
    const GROUP_AFFINITY masks[] = {{.Mask = 12, .Group = 0}, {.Mask = 7, .Group = 1}};
    const GROUP_AFFINITY primary = {.Mask = 3, .Group = 0};
    REQUIRE(append_record(fixture, numa, NUMA_MASKS, &primary, sizeof(primary)));
    numa.Relationship = (LOGICAL_PROCESSOR_RELATIONSHIP)WINDOWS_RELATION_NUMA_NODE_EX;
    numa.NumaNode.NodeNumber = 1;
    set_affinity_count(&numa, NUMA_MASKS, 2);
    REQUIRE(append_record(fixture, numa, NUMA_MASKS, masks, sizeof(masks)));
    cache.Cache.Level = 3;
    cache.Cache.CacheSize = 8 * 1024 * 1024;
    REQUIRE(append_record(fixture, cache, CACHE_MASKS, &primary, sizeof(primary)));
    cache.Cache.Level = 2;
    cache.Cache.CacheSize = 1024 * 1024;
    set_affinity_count(&cache, CACHE_MASKS, 2);
    return append_record(fixture, cache, CACHE_MASKS, masks, sizeof(masks));
}

static bool check_symmetric_buffer(struct windows_fixture *fixture)
{
    struct cpu_topology_windows_summary summary;
    REQUIRE(append_core(fixture, 0, (GROUP_AFFINITY){.Mask = 3}));
    REQUIRE(append_core(fixture, 0, (GROUP_AFFINITY){.Mask = 12}));
    REQUIRE(append_groups(fixture, 1));
    REQUIRE(cpu_topology_parse_windows_ex_buffer_for_testing(fixture->bytes,
                                                              fixture->used, &summary));
    REQUIRE(!summary.has_hybrid_cores && summary.p_core_count == 2 && summary.e_core_count == 0);
    REQUIRE(summary.processor_groups == 1);
    return true;
}

static bool check_hybrid_buffer(void)
{
    struct windows_fixture fixture = {0};
    struct cpu_topology_windows_summary summary;
    REQUIRE(append_core(&fixture, 0, (GROUP_AFFINITY){.Mask = 1, .Group = 1}));
    REQUIRE(append_core(&fixture, 9, (GROUP_AFFINITY){.Mask = 3, .Group = 0}));
    REQUIRE(append_core(&fixture, 0, (GROUP_AFFINITY){.Mask = 2, .Group = 1}));
    REQUIRE(append_core(&fixture, 9, (GROUP_AFFINITY){.Mask = 12, .Group = 0}));
    REQUIRE(append_core(&fixture, 0, (GROUP_AFFINITY){.Mask = 4, .Group = 1}));
    REQUIRE(append_hybrid_details(&fixture));
    REQUIRE(append_groups(&fixture, 2));
    REQUIRE(cpu_topology_parse_windows_ex_buffer_for_testing(fixture.bytes,
                                                              fixture.used, &summary));
    REQUIRE(summary.has_hybrid_cores && summary.p_core_count == 2 && summary.e_core_count == 3);
    REQUIRE(summary.processor_groups == 2 && summary.numa_nodes == 2);
    REQUIRE(summary.l2_bytes == 1024 * 1024 && summary.l3_bytes == 8 * 1024 * 1024);
    return true;
}

static bool rejects_windows_buffer(const void *bytes, size_t size)
{
    struct cpu_topology_windows_summary summary = {.processor_groups = -1};
    REQUIRE(!cpu_topology_parse_windows_ex_buffer_for_testing(bytes, size, &summary));
    REQUIRE(summary.processor_groups == -1);
    return true;
}

static bool check_invalid_record_headers(struct windows_fixture fixture)
{
    REQUIRE(rejects_windows_buffer(fixture.bytes, fixture.used - 1));
    REQUIRE(rejects_windows_buffer(fixture.bytes, fixture.used + 1));

    const DWORD invalid_sizes[] = {0, RECORD_HEADER - 1, UINT32_MAX};
    for (size_t i = 0; i < sizeof(invalid_sizes) / sizeof(invalid_sizes[0]); i++) {
        size_t offset = fixture.used + offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Size);
        memcpy(fixture.bytes + offset, &invalid_sizes[i], sizeof(invalid_sizes[i]));
        REQUIRE(rejects_windows_buffer(fixture.bytes, fixture.used + RECORD_HEADER));
    }

    memmove(fixture.bytes + 1, fixture.bytes, fixture.used);
    REQUIRE(rejects_windows_buffer(fixture.bytes + 1, fixture.used));
    memmove(fixture.bytes, fixture.bytes + 1, fixture.used);

    /* Keep the base aligned and give the first core record an odd stride. */
    DWORD first_size = CORE_MASKS + sizeof(GROUP_AFFINITY);
    memmove(fixture.bytes + first_size + 1, fixture.bytes + first_size, fixture.used - first_size);
    first_size++;
    memcpy(fixture.bytes + offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Size),
           &first_size, sizeof(first_size));
    return rejects_windows_buffer(fixture.bytes, fixture.used + 1);
}

static bool check_invalid_record_payloads(struct windows_fixture fixture)
{
    const struct {
        int relationship;
        size_t prefix, count_offset, item_size;
    } cases[] = {
        {RelationProcessorCore, CORE_MASKS,
         offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Processor.GroupCount), sizeof(GROUP_AFFINITY)},
        {RelationCache, CACHE_MASKS, CACHE_MASKS - sizeof(WORD), sizeof(GROUP_AFFINITY)},
        {RelationNumaNode, NUMA_MASKS, NUMA_MASKS - sizeof(WORD), sizeof(GROUP_AFFINITY)},
        {WINDOWS_RELATION_NUMA_NODE_EX, NUMA_MASKS, NUMA_MASKS - sizeof(WORD), sizeof(GROUP_AFFINITY)},
        {RelationGroup, GROUP_INFO,
         offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Group.ActiveGroupCount), sizeof(PROCESSOR_GROUP_INFO)},
    };
    size_t valid_bytes = fixture.used;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX row = {
            .Relationship = (LOGICAL_PROCESSOR_RELATIONSHIP)cases[i].relationship,
        };
        REQUIRE(append_record(&fixture, row, RECORD_HEADER, NULL, 0));
        REQUIRE(rejects_windows_buffer(fixture.bytes, fixture.used));
        fixture.used = valid_bytes;

        if (cases[i].relationship == RelationGroup)
            row.Group.MaximumGroupCount = UINT16_MAX;
        const BYTE item[sizeof(PROCESSOR_GROUP_INFO)] = {0};
        WORD count = 1;
        memcpy((BYTE *)&row + cases[i].count_offset, &count, sizeof(count));
        REQUIRE(append_record(&fixture, row, cases[i].prefix, item, cases[i].item_size - 1));
        REQUIRE(rejects_windows_buffer(fixture.bytes, fixture.used));
        fixture.used = valid_bytes;

        count = UINT16_MAX;
        memcpy((BYTE *)&row + cases[i].count_offset, &count, sizeof(count));
        REQUIRE(append_record(&fixture, row, cases[i].prefix, item, cases[i].item_size));
        REQUIRE(rejects_windows_buffer(fixture.bytes, fixture.used));
        fixture.used = valid_bytes;
    }
    return true;
}

static bool check_synthetic_buffers(void)
{
    struct windows_fixture symmetric = {0};
    if (!check_symmetric_buffer(&symmetric) || !check_hybrid_buffer() ||
        !check_invalid_record_headers(symmetric) || !check_invalid_record_payloads(symmetric))
        return false;
    puts("synthetic buffers: symmetric=PASS hybrid=PASS malformed=PASS");
    return true;
}

static bool read_windows_counts(int *physical, struct cpu_topology_windows_summary *summary)
{
    DWORD bytes = 0;
    REQUIRE(!GetLogicalProcessorInformationEx(RelationAll, NULL, &bytes));
    REQUIRE(GetLastError() == ERROR_INSUFFICIENT_BUFFER && bytes > 0);
    void *records = zcl_malloc(bytes, "cpu_topology_windows_acceptance.records");
    REQUIRE(records != NULL);
    if (!GetLogicalProcessorInformationEx(RelationAll, records, &bytes)) {
        fprintf(stderr, "FAIL: Windows topology query (Win32 error %lu)\n", GetLastError());
        free(records);
        return false;
    }

    int classes[UCHAR_MAX + 1] = {0};
    for (const BYTE *cursor = records; cursor < (const BYTE *)records + bytes;) {
        const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *row =
            (const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *)cursor;
        switch ((int)row->Relationship) {
        case RelationProcessorCore: {
            /* The Windows PROCESSOR_RELATIONSHIP ABI puts Flags at byte 0 and
             * EfficiencyClass at byte 1 (Reserved[0] in older MinGW headers). */
            const uint8_t *raw = (const uint8_t *)&row->Processor;
            uint8_t eff_class = raw[1];
            ++classes[eff_class];
            ++*physical;
            break;
        }
        case RelationNumaNode:
        case WINDOWS_RELATION_NUMA_NODE_EX:
            ++summary->numa_nodes;
            break;
        case RelationCache:
            if (row->Cache.Level == 2 && row->Cache.CacheSize > summary->l2_bytes)
                summary->l2_bytes = row->Cache.CacheSize;
            if (row->Cache.Level == 3 && row->Cache.CacheSize > summary->l3_bytes)
                summary->l3_bytes = row->Cache.CacheSize;
            break;
        }
        cursor += row->Size;
    }
    free(records);
    for (int level = UCHAR_MAX; level >= 0; --level) {
        if (classes[level] == 0) continue;
        summary->p_core_count = classes[level];
        break;
    }
    summary->e_core_count = *physical - summary->p_core_count;
    summary->has_hybrid_cores = summary->e_core_count != 0;
    summary->processor_groups = GetActiveProcessorGroupCount();
    return true;
}

static bool check_diagnostics(const struct cpu_topology_windows_summary *observed)
{
    const struct { const char *key; int64_t value; } fields[] = {
        {"numa_nodes", observed->numa_nodes},
        {"processor_groups", observed->processor_groups},
        {"l2_bytes", observed->l2_bytes},
        {"l3_bytes", observed->l3_bytes},
        {"p_core_count", observed->p_core_count},
        {"e_core_count", observed->e_core_count},
    };
    struct json_value dump;
    json_init(&dump);
    bool ok = cpu_topology_dump_state_json(&dump, NULL);
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        const struct json_value *value = json_get(&dump, fields[i].key);
        ok &= value != NULL && json_get_int(value) == fields[i].value;
    }
    const struct json_value *hybrid = json_get(&dump, "has_hybrid_cores");
    ok &= hybrid != NULL && hybrid->type == JSON_BOOL &&
          json_get_bool(hybrid) == observed->has_hybrid_cores;
    json_free(&dump);
    REQUIRE(ok);
    return true;
}

static bool check_hardware_counts(int physical, int logical,
                                 const struct cpu_topology_windows_summary *observed,
                                 const struct cpu_topology_windows_summary *expected)
{
    REQUIRE(logical > 0 && (DWORD)logical == GetActiveProcessorCount(ALL_PROCESSOR_GROUPS));
    REQUIRE(physical > 0 && physical <= logical && cpu_topology_physical_cores() == physical);
    REQUIRE(observed->processor_groups > 0 && observed->processor_groups == expected->processor_groups);
    REQUIRE(observed->numa_nodes > 0 && observed->numa_nodes == expected->numa_nodes);
    REQUIRE(observed->l2_bytes > 0 && observed->l2_bytes == expected->l2_bytes);
    REQUIRE(observed->l3_bytes > 0 && observed->l3_bytes == expected->l3_bytes);
    return true;
}

static bool check_core_classes_and_report(int physical, int logical,
    const struct cpu_topology_windows_summary *observed,
    const struct cpu_topology_windows_summary *expected, double probe_us)
{
    REQUIRE(observed->p_core_count == expected->p_core_count);
    REQUIRE(observed->e_core_count == expected->e_core_count);
    REQUIRE(observed->has_hybrid_cores == expected->has_hybrid_cores);
    printf("cores=%d threads=%d groups=%d NUMA=%d L2=%" PRId64 " B L3=%" PRId64
           " B hybrid=%s P-cores=%d E-cores=%d probe=%.1f us\n",
           physical, logical, observed->processor_groups, observed->numa_nodes,
           observed->l2_bytes, observed->l3_bytes,
           observed->has_hybrid_cores ? "true" : "false",
           observed->p_core_count, observed->e_core_count, probe_us);
    return true;
}

static bool check_topology(void)
{
    LARGE_INTEGER frequency, start, end;
    struct cpu_topology_windows_summary observed, expected = {0};
    int physical = 0;
    REQUIRE(QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0);
    REQUIRE(QueryPerformanceCounter(&start));
    REQUIRE(cpu_topology_windows_summary(&observed));
    REQUIRE(QueryPerformanceCounter(&end));
    REQUIRE(strcmp(cpu_topology_source(), "windows") == 0);
    REQUIRE(read_windows_counts(&physical, &expected));
    int logical = cpu_topology_logical_cpus();
    return check_hardware_counts(physical, logical, &observed, &expected) &&
           check_diagnostics(&observed) &&
           check_core_classes_and_report(physical, logical, &observed, &expected,
               (double)(end.QuadPart - start.QuadPart) * 1e6 / (double)frequency.QuadPart);
}

static bool pin_and_observe(WORD group, BYTE cpu)
{
    REQUIRE(platform_thread_pin_group_cpu(group, cpu));
    PROCESSOR_NUMBER current;
    GetCurrentProcessorNumberEx(&current);
    REQUIRE(current.Group == group && current.Number == cpu);
    printf("pin verified: group=%u cpu=%u\n", (unsigned)group, (unsigned)cpu);
    return true;
}

static bool check_pin_targets(const GROUP_AFFINITY *original)
{
    int pinned = 0;
    for (BYTE cpu = 0; cpu < sizeof(original->Mask) * CHAR_BIT && pinned < 2; ++cpu) {
        if ((original->Mask & ((KAFFINITY)1 << cpu)) == 0) continue;
        if (!pin_and_observe(original->Group, cpu)) return false;
        ++pinned;
    }
    WORD groups = GetActiveProcessorGroupCount();
    if (groups > 1) {
        WORD other = (WORD)((original->Group + 1) % groups);
        if (!pin_and_observe(other, 0)) return false;
        ++pinned;
    }
    REQUIRE(pinned >= 2);
    REQUIRE(!platform_thread_pin_group_cpu(groups, 0));
    REQUIRE(GetLastError() == ERROR_INVALID_PARAMETER);
    REQUIRE(!platform_thread_pin_group_cpu(original->Group, UINT8_MAX));
    REQUIRE(GetLastError() == ERROR_INVALID_PARAMETER);
    puts("out-of-range group and CPU rejected");
    return true;
}

static bool check_first_inactive_cpu(HANDLE thread)
{
    DWORD active = GetActiveProcessorCount(0);
    REQUIRE(active > 0 && active <= 64);
    GROUP_AFFINITY before, after;
    REQUIRE(GetThreadGroupAffinity(thread, &before));
    REQUIRE(!platform_thread_pin_group_cpu(0, (uint8_t)active));
    REQUIRE(GetLastError() == ERROR_INVALID_PARAMETER);
    REQUIRE(GetThreadGroupAffinity(thread, &after));
    REQUIRE(after.Group == before.Group && after.Mask == before.Mask);
    printf("first inactive CPU rejected: group=0 cpu=%lu\n", active);
    return true;
}

static bool check_affinity(void)
{
    HANDLE thread = GetCurrentThread();
    GROUP_AFFINITY original;
    REQUIRE(GetThreadGroupAffinity(thread, &original));
    bool pinned = check_pin_targets(&original) && check_first_inactive_cpu(thread);
    REQUIRE(SetThreadGroupAffinity(thread, &original, NULL));
    return pinned;
}

static bool check_high_qos(void)
{
    REQUIRE(platform_process_set_high_qos());
    REQUIRE(platform_thread_set_high_qos());
    puts("HighQoS: process=PASS thread=PASS");
    return true;
}

static bool check_in_isolated_temp(void)
{
    wchar_t base[MAX_PATH], temp[MAX_PATH];
    DWORD count = GetTempPathW(MAX_PATH, base);
    REQUIRE(count > 0 && count < MAX_PATH);
    REQUIRE(GetTempFileNameW(base, L"zct", 0, temp));
    REQUIRE(DeleteFileW(temp));
    REQUIRE(CreateDirectoryW(temp, NULL));

    HANDLE self = GetCurrentProcess();
    DWORD before = 0, after = 0;
    bool ran = SetEnvironmentVariableW(L"TEMP", temp) &&
               SetEnvironmentVariableW(L"TMP", temp) &&
               GetProcessHandleCount(self, &before) &&
               check_synthetic_buffers() && check_topology() &&
               check_affinity() && check_high_qos();
    bool counted = GetProcessHandleCount(self, &after) != 0;
    REQUIRE(RemoveDirectoryW(temp));
    REQUIRE(GetFileAttributesW(temp) == INVALID_FILE_ATTRIBUTES);
    REQUIRE(ran && counted && before == after);
    printf("handle delta = %ld, temp leftovers = 0\n", (long)after - (long)before);
    return true;
}

int main(void)
{
    if (!check_in_isolated_temp()) return EXIT_FAILURE;
    puts("cpu_topology_windows_acceptance: PASS");
    return EXIT_SUCCESS;
}
