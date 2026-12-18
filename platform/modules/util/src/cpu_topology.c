/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * CPU topology organ — implementation. See util/cpu_topology.h.
 *
 * Scans, under each cpuN directory in sysfs, the topology and cache
 * subdirectories once, caches the result in a static struct, and never
 * allocates again. Two things are derived from raw sysfs text:
 *
 *   1. Physical core count — the number of distinct
 *      (physical_package_id, core_id) pairs across all present logical
 *      cpus. thread_siblings_list cross-checks the SMT width per core.
 *   2. L3 cache domains — the cache indexN entry with level 3, for each
 *      cpu, grouped by its shared_cpu_list (all cpus quoting the same
 *      list are in the same domain/CCD). size is parsed from the
 *      kernel's "<N>K" format.
 *
 * On Darwin, the host-published hw.logicalcpu/hw.physicalcpu and
 * hw.perflevelN sysctls provide the scheduler-facing shape. Performance
 * levels are descriptive only: macOS does not publish a stable CPU-id map,
 * so Z23 deliberately leaves placement to the Apple scheduler.
 *
 * If the native topology source is unreadable at all (containers,
 * non-Linux layouts, restricted hosts) the whole
 * scan degrades to ONE synthetic domain covering
 * sysconf(_SC_NPROCESSORS_ONLN) cpus with unknown L3 size — always usable,
 * never fatal. cpu_topology_source() reports which path was taken. */
#define _GNU_SOURCE /* pthread_setaffinity_np, CPU_SET */

#include "util/cpu_topology.h"

#include "base/safe_alloc.h"
#include "json/json.h"
#include "platform/logical_cpu.h"
#include "util/log_macros.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stddef.h>
#if !defined(_WIN32)
#include <sched.h>
#include <sys/stat.h>
#include <unistd.h>
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <sys/stat.h>
#endif
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__)
#include <sys/sysctl.h>
#endif

#define CPU_TOPOLOGY_DEFAULT_ROOT "/sys/devices/system/cpu"
#define CPU_TOPOLOGY_ROOT_MAX     256
#define CPU_TOPOLOGY_LINE_MAX     256

/* ── Module state ──────────────────────────────────────────────────── */

struct cpu_topology_state {
    bool    valid;
    int     logical_cpus;
    int     physical_cores;
    int     smt_width;     /* max thread_siblings_list width seen; 0 = unknown
                            * (fallback path, or /sys topology without
                            * thread_siblings_list) */
    int     domain_count;
    int     domain_of[CPU_TOPOLOGY_MAX_CPUS]; /* -1 == unassigned */
    struct cpu_topology_domain domains[CPU_TOPOLOGY_MAX_DOMAINS];
    int     performance_level_count;
    struct cpu_topology_performance_level
        performance_levels[CPU_TOPOLOGY_MAX_PERFORMANCE_LEVELS];
    struct cpu_topology_windows_summary windows;
    char    source[24]; /* "sysfs" | "darwin_sysctl" | "windows" | "fallback" */
};

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic bool g_inited = false;
static struct cpu_topology_state g_state;
static char g_sysfs_root[CPU_TOPOLOGY_ROOT_MAX] = CPU_TOPOLOGY_DEFAULT_ROOT;

/* ── Raw /sys readers ──────────────────────────────────────────────── */

#if !defined(_WIN32)
static bool sysfs_path_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

/* Read a whole small text file, trim trailing whitespace/newline. Returns
 * false (and leaves buf empty) on any open/read error — every caller
 * treats that as "this cpu doesn't have this file" and degrades gracefully,
 * never fatally. */
static bool sysfs_read_line(const char *path, char *buf, size_t bufsz)
{
    if (bufsz == 0) return false;
    buf[0] = '\0';
    FILE *f = fopen(path, "r");
    if (!f) return false;
    size_t n = fread(buf, 1, bufsz - 1, f);
    fclose(f);
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
                     buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
        buf[--n] = '\0';
    }
    return n > 0;
}

static bool ascii_digit(char c)
{
    return c >= '0' && c <= '9';
}

static bool decimal_text(const char *s)
{
    if (!ascii_digit(*s)) return false;
    while (ascii_digit(*s)) s++;
    return *s == '\0';
}

static bool sysfs_read_int(const char *path, int *out)
{
    char buf[64];
    if (!sysfs_read_line(path, buf, sizeof(buf))) return false;
    if (!decimal_text(buf + (buf[0] == '-'))) return false;
    char *end = NULL;
    errno = 0;
    long v = strtol(buf, &end, 10);
    if (errno == ERANGE || *end != '\0' || v < INT_MIN || v > INT_MAX)
        return false;
    *out = (int)v;
    return true;
}

/* Parse the kernel cache "size" file: digits followed by an optional
 * K/M/G unit suffix (observed on Linux: always "<digits>K"). Returns 0 on
 * a malformed/absent value — callers treat 0 as "unknown", not fatal. */
static int64_t cache_size_multiplier(const char *suffix)
{
    if (*suffix == '\0') return 1;
    if (suffix[1] != '\0') return 0;
    switch (*suffix) {
    case 'K': case 'k': return INT64_C(1024);
    case 'M': case 'm': return INT64_C(1024) * 1024;
    case 'G': case 'g': return INT64_C(1024) * 1024 * 1024;
    default: return 0;
    }
}

static int64_t parse_size_bytes(const char *s)
{
    if (!s || !ascii_digit(*s)) return 0;
    char *end = NULL;
    errno = 0;
    long long v = strtoll(s, &end, 10);
    if (errno == ERANGE || v < 0) return 0;
    int64_t mult = cache_size_multiplier(end);
    if (mult == 0 || v > INT64_MAX / mult) return 0;
    return (int64_t)v * mult;
}

static bool cpu_list_number(const char **cursor, unsigned long *value)
{
    if (!ascii_digit(**cursor)) return false;
    char *end = NULL;
    errno = 0;
    *value = strtoul(*cursor, &end, 10);
    if (errno == ERANGE) return false;
    *cursor = end;
    return true;
}

static bool cpu_list_range(const char **cursor, unsigned long *lo,
                            unsigned long *hi)
{
    if (!cpu_list_number(cursor, lo)) return false;
    *hi = *lo;
    if (**cursor == '-') {
        (*cursor)++;
        if (!cpu_list_number(cursor, hi)) return false;
    }
    if (**cursor != '\0' && **cursor != ',') return false;
    if (*lo > *hi || *lo >= CPU_TOPOLOGY_MAX_CPUS) return false;
    if (*hi >= CPU_TOPOLOGY_MAX_CPUS) *hi = CPU_TOPOLOGY_MAX_CPUS - 1;
    return true;
}

/* Expand a Linux "list" string ("0-7,16-23" or "3" or "0,2,4-6") into
 * individual cpu ids, appended to out[] (capacity cap, starting at
 * *count). Silently stops appending past cap (never overruns) — a
 * pathological >CPU_TOPOLOGY_MAX_CPUS list just gets truncated, which
 * still leaves the module usable rather than fatally erroring. */
static void expand_cpu_list(const char *list, int *out, int cap, int *count)
{
    const char *p = list;
    while (p && *p) {
        const char *comma = strchr(p, ',');
        unsigned long lo, hi;
        if (cpu_list_range(&p, &lo, &hi)) {
            for (unsigned long c = lo; c <= hi; c++) {
                if (*count >= cap) return;
                out[(*count)++] = (int)c;
            }
        }
        p = comma ? comma + 1 : NULL;
    }
}
#endif

/* ── Scan ──────────────────────────────────────────────────────────── */

/* Online logical-cpu count, the one host primitive the fallback path needs.
 *
 * Delegates to platform_logical_cpu_count() rather than carrying a second
 * copy: that primitive already answers this exact question on every host,
 * including the Windows processor-group handling and the API-floor fallback,
 * and two implementations of "how many CPUs" is precisely how the two drift
 * apart. It is documented to return >= 1 always -- a zero here would be
 * reported as a machine with no CPUs, which is never true of a host that is
 * running this code. */
static int sysconf_cpu_count(void)
{
    uint32_t n = platform_logical_cpu_count();
    return n > (uint32_t)INT_MAX ? INT_MAX : (int)n;
}

static void fill_fallback(struct cpu_topology_state *st)
{
    memset(st, 0, sizeof(*st));
    for (int i = 0; i < CPU_TOPOLOGY_MAX_CPUS; i++) st->domain_of[i] = -1;

    int n = sysconf_cpu_count();
    if (n > CPU_TOPOLOGY_MAX_CPUS) n = CPU_TOPOLOGY_MAX_CPUS;

    st->logical_cpus  = n;
    st->physical_cores = n; /* SMT topology unknown on the fallback path */
    st->smt_width     = 0;  /* unknown */
    st->domain_count  = 1;
    st->domains[0].id = 0;
    st->domains[0].l3_size_bytes = 0;
    st->domains[0].cpu_count = n;
    for (int i = 0; i < n; i++) {
        st->domains[0].cpus[i] = i;
        st->domain_of[i] = 0;
    }
    snprintf(st->source, sizeof(st->source), "fallback");
    st->valid = true;
}

#if defined(__APPLE__)
static bool darwin_sysctl_int(const char *name, int *out)
{
    int value = 0;
    size_t size = sizeof(value);
    if (sysctlbyname(name, &value, &size, NULL, 0) != 0 ||
        size != sizeof(value) || value < 0)
        return false;
    *out = value;
    return true;
}

static bool darwin_sysctl_i64(const char *name, int64_t *out)
{
    uint64_t value = 0;
    size_t size = sizeof(value);
    if (sysctlbyname(name, &value, &size, NULL, 0) != 0 ||
        size != sizeof(value) || value > (uint64_t)INT64_MAX)
        return false;
    *out = (int64_t)value;
    return true;
}

static void darwin_sysctl_text(const char *name, char *out, size_t out_size)
{
    if (!out || out_size == 0) return;
    out[0] = '\0';
    size_t size = out_size;
    if (sysctlbyname(name, out, &size, NULL, 0) != 0 || size == 0 ||
        size > out_size) {
        out[0] = '\0';
        return;
    }
    out[out_size - 1] = '\0';
}

static bool darwin_read_performance_level(struct cpu_topology_state *st,
                                          int i)
{
    char key[64];
    struct cpu_topology_performance_level *level =
        &st->performance_levels[st->performance_level_count];
    snprintf(key, sizeof(key), "hw.perflevel%d.logicalcpu", i);
    bool level_logical = darwin_sysctl_int(key, &level->logical_cpus);
    snprintf(key, sizeof(key), "hw.perflevel%d.physicalcpu", i);
    bool level_physical =
        darwin_sysctl_int(key, &level->physical_cores);
    if (!level_logical && !level_physical)
        return false;
    snprintf(key, sizeof(key), "hw.perflevel%d.name", i);
    darwin_sysctl_text(key, level->name, sizeof(level->name));
    if (level->name[0] == '\0')
        snprintf(level->name, sizeof(level->name), "level%d", i);
    snprintf(key, sizeof(key), "hw.perflevel%d.l2cachesize", i);
    (void)darwin_sysctl_i64(key, &level->l2_size_bytes);
    return true;
}

static void darwin_scan_performance_levels(struct cpu_topology_state *st)
{
    int levels = 0;
    if (darwin_sysctl_int("hw.nperflevels", &levels) && levels > 0) {
        if (levels > CPU_TOPOLOGY_MAX_PERFORMANCE_LEVELS)
            levels = CPU_TOPOLOGY_MAX_PERFORMANCE_LEVELS;
        for (int i = 0; i < levels; i++) {
            if (darwin_read_performance_level(st, i))
                st->performance_level_count++;
        }
    }
}

static bool scan_darwin(struct cpu_topology_state *st)
{
    fill_fallback(st);

    int logical = 0;
    int physical = 0;
    bool have_logical = darwin_sysctl_int("hw.logicalcpu", &logical) &&
                        logical > 0;
    bool have_physical = darwin_sysctl_int("hw.physicalcpu", &physical) &&
                         physical > 0;
    if (!have_logical && !have_physical)
        return false;

    if (have_logical) {
        if (logical > CPU_TOPOLOGY_MAX_CPUS)
            logical = CPU_TOPOLOGY_MAX_CPUS;
        st->logical_cpus = logical;
        st->domains[0].cpu_count = logical;
        for (int i = 0; i < CPU_TOPOLOGY_MAX_CPUS; i++)
            st->domain_of[i] = -1;
        for (int i = 0; i < logical; i++) {
            st->domains[0].cpus[i] = i;
            st->domain_of[i] = 0;
        }
    }
    if (have_physical)
        st->physical_cores = physical > st->logical_cpus
            ? st->logical_cpus : physical;

    darwin_scan_performance_levels(st);

    snprintf(st->source, sizeof(st->source), "darwin_sysctl");
    st->valid = st->logical_cpus > 0;
    return st->valid;
}
#endif

#if defined(_WIN32)
/* Win32 relationship values that older MinGW headers do not name. */
enum {
    WINDOWS_RELATION_PROCESSOR_DIE = 5,
    WINDOWS_RELATION_NUMA_NODE_EX = 6,
    WINDOWS_RELATION_PROCESSOR_MODULE = 7,
};

_Static_assert(offsetof(PROCESSOR_RELATIONSHIP, Flags) == 0 &&
               offsetof(PROCESSOR_RELATIONSHIP, GroupCount) == 22,
               "Win32 processor relationship prefix changed");
_Static_assert(offsetof(CACHE_RELATIONSHIP, GroupMask) == 32 &&
               offsetof(NUMA_NODE_RELATIONSHIP, GroupMask) == 24,
               "Win32 affinity mask offsets changed");

struct windows_core_classes {
    BYTE highest;
    int highest_count;
};

static int windows_group_cpu_id(WORD group, BYTE bit)
{
    uint64_t id = bit;
    for (WORD g = 0; g < group; g++)
        id += GetActiveProcessorCount(g);
    return id < CPU_TOPOLOGY_MAX_CPUS ? (int)id : -1;
}

static int windows_mask_count(KAFFINITY mask)
{
    int count = 0;
    while (mask) {
        count += (int)(mask & 1u);
        mask >>= 1;
    }
    return count;
}

static void windows_note_core(struct cpu_topology_state *st,
                              struct windows_core_classes *classes,
                              const PROCESSOR_RELATIONSHIP *core,
                              const BYTE *masks)
{
    st->physical_cores++;
    int siblings = 0;
    for (WORD i = 0; i < core->GroupCount; i++) {
        GROUP_AFFINITY mask;
        memcpy(&mask, masks + i * sizeof(mask), sizeof(mask));
        siblings += windows_mask_count(mask.Mask);
    }
    if (siblings > st->smt_width) st->smt_width = siblings;

    /* The Windows PROCESSOR_RELATIONSHIP ABI puts Flags at byte 0 and
     * EfficiencyClass at byte 1 (Reserved[0] in older MinGW headers). */
    const uint8_t *raw = (const uint8_t *)core;
    uint8_t eff_class = raw[1];
    if (eff_class > classes->highest) {
        classes->highest = eff_class;
        classes->highest_count = 0;
    }
    if (eff_class == classes->highest)
        classes->highest_count++;
}

static void windows_fill_domain_cpus(struct cpu_topology_state *st,
                                     struct cpu_topology_domain *domain,
                                     GROUP_AFFINITY affinity)
{
    for (BYTE bit = 0; bit < sizeof(KAFFINITY) * 8; bit++) {
        if ((affinity.Mask & ((KAFFINITY)1 << bit)) == 0)
            continue;
        int cpu = windows_group_cpu_id(affinity.Group, bit);
        if (cpu >= 0 && domain->cpu_count < CPU_TOPOLOGY_MAX_CPUS) {
            domain->cpus[domain->cpu_count++] = cpu;
            st->domain_of[cpu] = domain->id;
        }
    }
}

static void windows_note_cache(struct cpu_topology_state *st,
                               const CACHE_RELATIONSHIP *cache,
                               const BYTE *masks, WORD groups)
{
    if (cache->Level == 2 && cache->CacheSize > st->windows.l2_bytes)
        st->windows.l2_bytes = cache->CacheSize;
    if (cache->Level != 3) return;
    if (cache->CacheSize > st->windows.l3_bytes)
        st->windows.l3_bytes = cache->CacheSize;
    if (st->domain_count == CPU_TOPOLOGY_MAX_DOMAINS) return;

    struct cpu_topology_domain *domain = &st->domains[st->domain_count];
    domain->id = st->domain_count;
    domain->l3_size_bytes = cache->CacheSize;
    for (WORD i = 0; i < groups; i++) {
        GROUP_AFFINITY mask;
        memcpy(&mask, masks + i * sizeof(mask), sizeof(mask));
        windows_fill_domain_cpus(st, domain, mask);
    }
    st->domain_count++;
}

static bool windows_counted_payload_fits(size_t size, size_t prefix,
                                         WORD count, size_t item_size)
{
    /* Bound by division before any count-by-size multiplication. */
    return size >= prefix && count > 0 && count <= (size - prefix) / item_size;
}

static bool windows_read_processor(struct cpu_topology_state *st,
                                   struct windows_core_classes *classes,
                                   const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *row,
                                   const BYTE *bytes)
{
    size_t masks = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Processor.GroupMask);
    if (row->Size < masks ||
        !windows_counted_payload_fits(row->Size, masks, row->Processor.GroupCount,
                                     sizeof(GROUP_AFFINITY))) return false;
    if (row->Relationship == RelationProcessorCore)
        windows_note_core(st, classes, &row->Processor, bytes + masks);
    return true;
}

static WORD windows_affinity_count(const BYTE *masks)
{
    /* GroupCount occupies the last WORD of the legacy reserved bytes. */
    WORD count;
    memcpy(&count, masks - sizeof(count), sizeof(count));
    return count;
}

static bool windows_read_cache(struct cpu_topology_state *st,
                               const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *row,
                               const BYTE *bytes)
{
    size_t masks = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Cache.GroupMask);
    if (row->Size < masks) return false;
    WORD count = windows_affinity_count(bytes + masks);
    if (count == 0) count = 1; /* Legacy records carry a single mask. */
    if (!windows_counted_payload_fits(row->Size, masks, count,
                                     sizeof(GROUP_AFFINITY))) return false;
    windows_note_cache(st, &row->Cache, bytes + masks, count);
    return true;
}

static bool windows_read_numa(struct cpu_topology_state *st,
                              const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *row,
                              const BYTE *bytes)
{
    size_t masks = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, NumaNode.GroupMask);
    if (row->Size < masks) return false;
    WORD count = windows_affinity_count(bytes + masks);
    if (count == 0 && row->Relationship == RelationNumaNode) count = 1;
    if (!windows_counted_payload_fits(row->Size, masks, count,
                                     sizeof(GROUP_AFFINITY))) return false;
    st->windows.numa_nodes++;
    return true;
}

static bool windows_read_groups(struct cpu_topology_state *st,
                                const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *row)
{
    size_t info = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Group.GroupInfo);
    if (row->Size < info) return false;
    WORD active = row->Group.ActiveGroupCount;
    if (active > row->Group.MaximumGroupCount ||
        !windows_counted_payload_fits(row->Size, info, active,
                                     sizeof(PROCESSOR_GROUP_INFO))) return false;
    st->windows.processor_groups = active;
    return true;
}

static bool windows_read_relationship(struct cpu_topology_state *st,
                                      struct windows_core_classes *classes,
                                      const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *row,
                                      const BYTE *bytes)
{
    switch ((int)row->Relationship) {
    case RelationProcessorCore:
    case RelationProcessorPackage:
    case WINDOWS_RELATION_PROCESSOR_DIE:
    case WINDOWS_RELATION_PROCESSOR_MODULE:
        return windows_read_processor(st, classes, row, bytes);
    case RelationCache:
        return windows_read_cache(st, row, bytes);
    case RelationNumaNode:
    case WINDOWS_RELATION_NUMA_NODE_EX:
        return windows_read_numa(st, row, bytes);
    case RelationGroup:
        return windows_read_groups(st, row);
    }
    return false;
}

static bool windows_read_record(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *row,
                                const BYTE *cursor, size_t remaining)
{
    size_t header = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Processor);
    if (remaining < header ||
        (uintptr_t)cursor % alignof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX) != 0)
        return false;
    memcpy(row, cursor, header);
    if (row->Size < header || row->Size > remaining) return false;
    size_t copied = row->Size < sizeof(*row) ? row->Size : sizeof(*row);
    memcpy((BYTE *)row + header, cursor + header, copied - header);
    return true;
}

static bool windows_parse_records(struct cpu_topology_state *st,
                                  const void *records, size_t bytes)
{
    struct windows_core_classes classes = {0};
    const BYTE *cursor = records;
    while (bytes > 0) {
        SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX row;
        if (!windows_read_record(&row, cursor, bytes) ||
            !windows_read_relationship(st, &classes, &row, cursor)) return false;
        cursor += row.Size;
        bytes -= row.Size;
    }
    st->windows.p_core_count = classes.highest_count;
    st->windows.e_core_count = st->physical_cores - classes.highest_count;
    st->windows.has_hybrid_cores = st->windows.e_core_count > 0;
    return st->physical_cores > 0 && st->windows.processor_groups > 0;
}

#ifdef ZCL_TESTING
bool cpu_topology_parse_windows_ex_buffer_for_testing(
    const void *records, size_t bytes, struct cpu_topology_windows_summary *out)
{
    struct cpu_topology_state st = {0};
    if (!records || !out || !windows_parse_records(&st, records, bytes)) return false;
    *out = st.windows;
    return true;
}
#endif

static void windows_assign_orphan_cpus(struct cpu_topology_state *st)
{
    for (int cpu = 0; cpu < st->logical_cpus; cpu++) {
        if (st->domain_of[cpu] < 0 &&
            st->domains[0].cpu_count < CPU_TOPOLOGY_MAX_CPUS) {
            st->domains[0].cpus[st->domains[0].cpu_count++] = cpu;
            st->domain_of[cpu] = 0;
        }
    }
}

static bool scan_windows(struct cpu_topology_state *st)
{
    DWORD bytes = 0;
    if (GetLogicalProcessorInformationEx(RelationAll, NULL, &bytes) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes == 0)
        return false;
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *records =
        zcl_malloc(bytes, "cpu_topology.windows_records");
    if (!records || !GetLogicalProcessorInformationEx(RelationAll, records,
                                                        &bytes)) {
        free(records);
        return false;
    }

    memset(st, 0, sizeof(*st));
    for (int i = 0; i < CPU_TOPOLOGY_MAX_CPUS; i++) st->domain_of[i] = -1;
    st->logical_cpus = sysconf_cpu_count();
    if (st->logical_cpus > CPU_TOPOLOGY_MAX_CPUS)
        st->logical_cpus = CPU_TOPOLOGY_MAX_CPUS;

    bool scanned = windows_parse_records(st, records, bytes);
    free(records);
    if (!scanned) return false;

    if (st->physical_cores > st->logical_cpus)
        st->physical_cores = st->logical_cpus;
    if (st->domain_count == 0) st->domain_count = 1;
    windows_assign_orphan_cpus(st);
    snprintf(st->source, sizeof(st->source), "windows");
    st->valid = true;
    return true;
}
#endif

/* Find the L3 cache index dir under cpu<cpu>/cache and read its size +
 * shared_cpu_list. Returns false if this cpu has no level==3 cache entry
 * (e.g. containers that expose topology but not cache info). */
#if !defined(_WIN32)
static bool find_l3_cache(const char *root, int cpu, int64_t *size_out,
                          char *shared_list_out, size_t shared_list_cap)
{
    for (int idx = 0; idx < 16; idx++) {
        char base[CPU_TOPOLOGY_ROOT_MAX + 64];
        snprintf(base, sizeof(base), "%s/cpu%d/cache/index%d", root, cpu, idx);
        if (!sysfs_path_exists(base)) {
            if (idx == 0) continue; /* index0 sometimes absent; keep trying */
            break;
        }
        char level_path[sizeof(base) + 16];
        snprintf(level_path, sizeof(level_path), "%s/level", base);
        int level = 0;
        if (!sysfs_read_int(level_path, &level) || level != 3) continue;

        char size_path[sizeof(base) + 16];
        snprintf(size_path, sizeof(size_path), "%s/size", base);
        char size_buf[64];
        sysfs_read_line(size_path, size_buf, sizeof(size_buf));
        *size_out = parse_size_bytes(size_buf);

        char shared_path[sizeof(base) + 32];
        snprintf(shared_path, sizeof(shared_path), "%s/shared_cpu_list", base);
        if (!sysfs_read_line(shared_path, shared_list_out, shared_list_cap))
            return false;
        return true;
    }
    return false;
}

/* Read topology/thread_siblings_list for `cpu` and return how many entries
 * it expands to (the SMT width of that cpu's core; 0 if unavailable). Used
 * only to cross-check the (package,core) pair count — not stored per-cpu,
 * since the domain/physical-core model above is already sufficient for
 * the public API. */
static int smt_width_of(const char *root, int cpu)
{
    char path[CPU_TOPOLOGY_ROOT_MAX + 64];
    snprintf(path, sizeof(path), "%s/cpu%d/topology/thread_siblings_list",
             root, cpu);
    char buf[CPU_TOPOLOGY_LINE_MAX];
    if (!sysfs_read_line(path, buf, sizeof(buf))) return 0;
    int tmp[64];
    int count = 0;
    expand_cpu_list(buf, tmp, (int)(sizeof(tmp) / sizeof(tmp[0])), &count);
    return count;
}

/* Full /sys scan. Returns false if the root itself is unusable (missing,
 * or yields zero present logical cpus) — caller falls back on false. */
struct sysfs_cores {
    struct { int pkg; int core; } seen[CPU_TOPOLOGY_MAX_CPUS];
    int count;
    int max_smt_width;
};

/* Unique (package,core) pairs seen, for physical-core counting. */
static void sysfs_note_core(struct sysfs_cores *cores, const char *root,
                            int cpu, int pkg, int core)
{
    bool seen = false;
    for (int i = 0; i < cores->count; i++) {
        if (cores->seen[i].pkg == pkg && cores->seen[i].core == core) {
            seen = true;
            break;
        }
    }
    if (!seen && cores->count < CPU_TOPOLOGY_MAX_CPUS) {
        cores->seen[cores->count].pkg = pkg;
        cores->seen[cores->count].core = core;
        cores->count++;
    }
    int w = smt_width_of(root, cpu);
    if (w > cores->max_smt_width) cores->max_smt_width = w;
}

static void sysfs_note_topology(struct sysfs_cores *cores, const char *root,
                                const char *cpu_dir, int cpu)
{
    char pkg_path[CPU_TOPOLOGY_ROOT_MAX + 72];
    char core_path[CPU_TOPOLOGY_ROOT_MAX + 72];
    snprintf(pkg_path, sizeof(pkg_path),
             "%s/topology/physical_package_id", cpu_dir);
    snprintf(core_path, sizeof(core_path), "%s/topology/core_id", cpu_dir);

    int pkg = 0, core = 0;
    if (sysfs_read_int(pkg_path, &pkg) && sysfs_read_int(core_path, &core))
        sysfs_note_core(cores, root, cpu, pkg, core);
}

/* Adds the L3 domain of `cpu` when one is described and capacity remains. */
static void sysfs_add_l3_domain(struct cpu_topology_state *st,
                                const char *root, int cpu)
{
    int64_t l3_size = 0;
    char shared_list[CPU_TOPOLOGY_LINE_MAX];
    if (!find_l3_cache(root, cpu, &l3_size, shared_list, sizeof(shared_list)))
        return;
    if (st->domain_count >= CPU_TOPOLOGY_MAX_DOMAINS)
        return;
    struct cpu_topology_domain *d = &st->domains[st->domain_count];
    d->id = st->domain_count;
    d->l3_size_bytes = l3_size;
    d->cpu_count = 0;
    expand_cpu_list(shared_list, d->cpus, CPU_TOPOLOGY_MAX_CPUS,
                    &d->cpu_count);
    for (int i = 0; i < d->cpu_count; i++) {
        int c = d->cpus[i];
        if (c >= 0 && c < CPU_TOPOLOGY_MAX_CPUS) st->domain_of[c] = d->id;
    }
    st->domain_count++;
}

static void sysfs_close_domains(struct cpu_topology_state *st,
                                int present_count)
{
    /* No cache info anywhere (containers with topology/ but no cache/) —
     * synthesize one domain covering every present cpu so every logical
     * cpu still resolves to a domain and the pin API stays usable. */
    if (st->domain_count == 0) {
        struct cpu_topology_domain *d = &st->domains[0];
        d->id = 0;
        d->l3_size_bytes = 0;
        d->cpu_count = present_count;
        for (int i = 0; i < present_count; i++) {
            d->cpus[i] = i;
            st->domain_of[i] = 0;
        }
        st->domain_count = 1;
        return;
    }
    /* Any present cpu that found no L3 entry (heterogeneous /sys
     * export) still needs a domain — fold it into domain 0 rather
     * than leaving a -1 hole that domain_of()/pin_thread() cannot
     * serve. */
    for (int i = 0; i < present_count; i++) {
        if (st->domain_of[i] == -1) {
            struct cpu_topology_domain *d = &st->domains[0];
            if (d->cpu_count < CPU_TOPOLOGY_MAX_CPUS) {
                d->cpus[d->cpu_count++] = i;
                st->domain_of[i] = d->id;
            }
        }
    }
}

static bool scan_sysfs(const char *root, struct cpu_topology_state *st)
{
    if (!sysfs_path_exists(root)) return false;

    memset(st, 0, sizeof(*st));
    for (int i = 0; i < CPU_TOPOLOGY_MAX_CPUS; i++) st->domain_of[i] = -1;

    struct sysfs_cores cores = {0};
    int present_count = 0;
    for (int cpu = 0; cpu < CPU_TOPOLOGY_MAX_CPUS; cpu++) {
        char cpu_dir[CPU_TOPOLOGY_ROOT_MAX + 32];
        snprintf(cpu_dir, sizeof(cpu_dir), "%s/cpu%d", root, cpu);
        if (!sysfs_path_exists(cpu_dir)) {
            if (cpu == 0) continue; /* tolerate an absent cpu0 (unusual, but
                                     * don't permanently bail on index 0) */
            break; /* Linux numbers logical cpus contiguously from 0; a
                    * gap means we've walked past the last present cpu. */
        }
        present_count = cpu + 1;
        sysfs_note_topology(&cores, root, cpu_dir, cpu);
        if (st->domain_of[cpu] != -1) continue; /* already assigned by a
                                                    * sibling's shared_cpu_list */
        sysfs_add_l3_domain(st, root, cpu);
    }

    if (present_count == 0) return false;
    if (present_count > CPU_TOPOLOGY_MAX_CPUS) present_count = CPU_TOPOLOGY_MAX_CPUS;
    st->logical_cpus = present_count;
    st->physical_cores = cores.count > 0 ? cores.count : present_count;
    st->smt_width = cores.max_smt_width;
    sysfs_close_domains(st, present_count);

    snprintf(st->source, sizeof(st->source), "sysfs");
    st->valid = true;
    return true;
}
#endif

/* ── Lifecycle ─────────────────────────────────────────────────────── */

bool cpu_topology_init(void)
{
    if (atomic_load(&g_inited)) return g_state.valid;

    pthread_mutex_lock(&g_lock);
    if (atomic_load(&g_inited)) {
        pthread_mutex_unlock(&g_lock);
        return g_state.valid;
    }

    struct cpu_topology_state st;
#if defined(_WIN32)
    if (!scan_windows(&st))
        fill_fallback(&st);
#elif defined(__APPLE__)
    if (strcmp(g_sysfs_root, CPU_TOPOLOGY_DEFAULT_ROOT) == 0) {
        if (!scan_darwin(&st))
            fill_fallback(&st);
    } else if (!scan_sysfs(g_sysfs_root, &st)) {
        /* Preserve the deterministic fixture seam on Darwin. A nonexistent
         * override still proves the generic fallback; a real fixture can
         * exercise the platform-neutral sysfs parser without Linux hardware. */
        fill_fallback(&st);
    }
#else
    if (!scan_sysfs(g_sysfs_root, &st)) {
        fill_fallback(&st);
    }
#endif
    g_state = st;
    atomic_store(&g_inited, true);
    pthread_mutex_unlock(&g_lock);

    if (!g_state.valid) {
        LOG_FAIL("cpu_topology",
                 "init: both /sys scan and sysconf fallback failed to "
                 "produce a usable topology");
    }
    return true;
}

void cpu_topology_set_sysfs_root_for_testing(const char *root)
{
    pthread_mutex_lock(&g_lock);
    if (root) {
        snprintf(g_sysfs_root, sizeof(g_sysfs_root), "%s", root);
    } else {
        snprintf(g_sysfs_root, sizeof(g_sysfs_root), "%s",
                 CPU_TOPOLOGY_DEFAULT_ROOT);
    }
    pthread_mutex_unlock(&g_lock);
}

#ifdef ZCL_TESTING
void cpu_topology_reset_for_testing(void)
{
    pthread_mutex_lock(&g_lock);
    memset(&g_state, 0, sizeof(g_state));
    atomic_store(&g_inited, false);
    pthread_mutex_unlock(&g_lock);
}
#endif

/* ── Queries ───────────────────────────────────────────────────────── */

int cpu_topology_logical_cpus(void)
{
    cpu_topology_init();
    return g_state.logical_cpus;
}

int cpu_topology_physical_cores(void)
{
    cpu_topology_init();
    return g_state.physical_cores;
}

int cpu_topology_l3_domains(void)
{
    cpu_topology_init();
    return g_state.domain_count;
}

int cpu_topology_domain_of(int cpu)
{
    cpu_topology_init();
    if (cpu < 0 || cpu >= CPU_TOPOLOGY_MAX_CPUS) return -1;
    return g_state.domain_of[cpu];
}

int cpu_topology_largest_l3_domain_cpus(int *out, int cap)
{
    cpu_topology_init();
    if (!out || cap <= 0 || g_state.domain_count <= 0) return 0;

    int best = 0;
    for (int i = 1; i < g_state.domain_count; i++) {
        if (g_state.domains[i].l3_size_bytes > g_state.domains[best].l3_size_bytes)
            best = i;
    }

    int n = g_state.domains[best].cpu_count;
    if (n > cap) n = cap;
    memcpy(out, g_state.domains[best].cpus, (size_t)n * sizeof(int));
    return n;
}

bool cpu_topology_domain_at(int idx, struct cpu_topology_domain *out)
{
    cpu_topology_init();
    if (!out || idx < 0 || idx >= g_state.domain_count)
        LOG_FAIL("cpu_topology", "Cannot read CPU group %d (available groups: %d). Check the CPU group selection and try again.",
                 idx, g_state.domain_count);
    *out = g_state.domains[idx];
    return true;
}

const char *cpu_topology_source(void)
{
    cpu_topology_init();
    return g_state.source;
}

bool cpu_topology_windows_summary(struct cpu_topology_windows_summary *out)
{
    if (!out || !cpu_topology_init() || g_state.windows.processor_groups == 0)
        return false;
    *out = g_state.windows;
    return true;
}

int cpu_topology_performance_levels(void)
{
    cpu_topology_init();
    return g_state.performance_level_count;
}

bool cpu_topology_performance_level_at(
    int idx, struct cpu_topology_performance_level *out)
{
    cpu_topology_init();
    if (!out || idx < 0 || idx >= g_state.performance_level_count)
        return false;
    *out = g_state.performance_levels[idx];
    return true;
}

/* ── Pinning ───────────────────────────────────────────────────────── */

bool cpu_topology_pin_thread(pthread_t thread, int domain)
{
    cpu_topology_init();
    if (domain < 0 || domain >= g_state.domain_count) {
        LOG_FAIL("cpu_topology", "Cannot assign work to CPU group %d (available groups: %d). Choose a listed CPU group.",
                 domain, g_state.domain_count);
    }

#if defined(__linux__)
    cpu_set_t set;
    CPU_ZERO(&set);
    int n = g_state.domains[domain].cpu_count;
    for (int i = 0; i < n; i++) {
        int c = g_state.domains[domain].cpus[i];
        if (c >= 0 && c < CPU_SETSIZE) CPU_SET(c, &set);
    }

#if defined(__ANDROID__)
    /* Bionic has no pthread affinity setter. A foreign thread's kernel tid
     * can be recycled between lookup and placement even while its pthread
     * handle remains joinable. Only self-placement avoids that race. */
    int rc = pthread_equal(thread, pthread_self()) ? 0 : ENOTSUP;
    if (rc == 0 && sched_setaffinity(0, sizeof(set), &set) != 0)
        rc = errno;
#else
    int rc = pthread_setaffinity_np(thread, sizeof(set), &set);
#endif
    if (rc != 0) {
        LOG_FAIL("cpu_topology",
                 "Cannot assign this worker to CPU group %d: "
                 "errno=%d (%s). Check which CPUs this process is allowed to use.", domain, rc, strerror(rc));
    }
    return true;
#else
    (void)thread;
    return false;
#endif
}

/* ── Introspection ─────────────────────────────────────────────────── */

bool cpu_topology_dump_state_json(struct json_value *out, const char *key)
{
    (void)key;
    if (!out) return false;
    cpu_topology_init();
    json_set_object(out);

    json_push_kv_str(out, "source", g_state.source);
    json_push_kv_int(out, "logical_cpus", g_state.logical_cpus);
    json_push_kv_int(out, "physical_cores", g_state.physical_cores);
    json_push_kv_int(out, "smt_threads_per_core", g_state.smt_width);
    json_push_kv_int(out, "l3_domains", g_state.domain_count);
    json_push_kv_int(out, "performance_level_count",
                     g_state.performance_level_count);

    const struct cpu_topology_windows_summary *windows = &g_state.windows;
    if (windows->processor_groups > 0) {
        json_push_kv_int(out, "numa_nodes", windows->numa_nodes);
        json_push_kv_int(out, "processor_groups", windows->processor_groups);
        json_push_kv_int(out, "l2_bytes", windows->l2_bytes);
        json_push_kv_int(out, "l3_bytes", windows->l3_bytes);
        json_push_kv_int(out, "p_core_count", windows->p_core_count);
        json_push_kv_int(out, "e_core_count", windows->e_core_count);
        json_push_kv_bool(out, "has_hybrid_cores", windows->has_hybrid_cores);
    }

    int largest = 0;
    for (int i = 1; i < g_state.domain_count; i++) {
        if (g_state.domains[i].l3_size_bytes > g_state.domains[largest].l3_size_bytes)
            largest = i;
    }
    json_push_kv_int(out, "largest_l3_domain", largest);
    json_push_kv_int(out, "largest_l3_size_bytes",
                     g_state.domains[largest].l3_size_bytes);

    struct json_value domains_arr;
    json_init(&domains_arr);
    json_set_array(&domains_arr);
    for (int i = 0; i < g_state.domain_count; i++) {
        const struct cpu_topology_domain *d = &g_state.domains[i];
        struct json_value dv;
        json_init(&dv);
        json_set_object(&dv);
        json_push_kv_int(&dv, "id", d->id);
        json_push_kv_int(&dv, "l3_size_bytes", d->l3_size_bytes);
        json_push_kv_int(&dv, "cpu_count", d->cpu_count);

        struct json_value cpus_arr;
        json_init(&cpus_arr);
        json_set_array(&cpus_arr);
        for (int c = 0; c < d->cpu_count; c++) {
            struct json_value cv;
            json_init(&cv);
            json_set_int(&cv, d->cpus[c]);
            json_push_back(&cpus_arr, &cv);
            json_free(&cv);
        }
        json_push_kv(&dv, "cpus", &cpus_arr);
        json_free(&cpus_arr);

        json_push_back(&domains_arr, &dv);
        json_free(&dv);
    }
    json_push_kv(out, "domains", &domains_arr);
    json_free(&domains_arr);

    struct json_value levels_arr;
    json_init(&levels_arr);
    json_set_array(&levels_arr);
    for (int i = 0; i < g_state.performance_level_count; i++) {
        const struct cpu_topology_performance_level *level =
            &g_state.performance_levels[i];
        struct json_value row;
        json_init(&row);
        json_set_object(&row);
        json_push_kv_str(&row, "name", level->name);
        json_push_kv_int(&row, "logical_cpus", level->logical_cpus);
        json_push_kv_int(&row, "physical_cores", level->physical_cores);
        json_push_kv_int(&row, "l2_size_bytes", level->l2_size_bytes);
        json_push_back(&levels_arr, &row);
        json_free(&row);
    }
    json_push_kv(out, "performance_levels", &levels_arr);
    json_free(&levels_arr);

    diag_push_health(out, g_state.valid,
                     g_state.valid ? "" : "topology scan produced no usable cpus");
    return true;
}
