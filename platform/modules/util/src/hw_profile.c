/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Hardware profile organ — implementation. See util/hw_profile.h.
 *
 * Four probes, each pure raw-syscall/sysfs/cpuid, no external deps:
 *   1. Online/physical core count — delegates to util/cpu_topology.h.
 *   2. Total RAM — sysconf(_SC_PHYS_PAGES) * sysconf(_SC_PAGE_SIZE) on Linux
 *      and the other POSIX hosts; platform/system_memory.h's per-OS
 *      primitive (sysctlbyname("hw.memsize") on Darwin, GlobalMemoryStatusEx
 *      on Windows) where _SC_PHYS_PAGES is absent or is not the documented
 *      total-RAM interface.
 *   3. ISA extensions — x86_64 __builtin_cpu_supports/CPUID, or the arm64
 *      OS feature report (Darwin sysctl / Linux AT_HWCAP).
 *   4. Datadir storage rotational flag — stat(datadir).st_dev -> major:minor
 *      -> resolve /sys/dev/block/<maj>:<min> -> if it's a partition (has a
 *      "partition" sibling file) walk up to the parent whole-disk dir ->
 *      read queue/rotational. Windows queries the volume's seek-penalty
 *      property after checking that its driver reports a direct storage bus.
 *
 * PORTABILITY AND HONESTY. This profile is published over the wire: peers
 * fetch a node's mesh observation document and compose their own verdict
 * from the cores/RAM/rotational facts in it. A probe that cannot observe its
 * answer on this host therefore reports UNKNOWN and never a plausible
 * substitute — a composing peer handles "unknown" correctly and cannot
 * detect an invented value. Concretely: RAM stays 0 when no primitive
 * answers, and the rotational flag's `known` out-parameter stays false
 * wherever the volume query or sysfs walk is unavailable (for example on
 * macOS, tmpfs, or when there is no datadir).
 *
 * Everything below the probes is pure/allocation-free so the derived
 * tunables and the monotonicity properties they promise are directly
 * unit-testable without touching /sys or spinning up a real DB. */

/* realpath() is declared by <stdlib.h> only under __USE_MISC/__USE_XOPEN_EXTENDED,
 * and the build's -D_POSIX_C_SOURCE=200809L sets neither. Without this the
 * declaration reaches the TU only through the glibc fortify inline that
 * -D_FORTIFY_SOURCE=2 pulls in at -O3 — so any -O0, -U_FORTIFY_SOURCE, or
 * non-glibc build fails with "implicit declaration of realpath", which is a
 * hard error in C23. Matches core/modules/net/src/connman.c and 26 other TUs. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "util/hw_profile.h"

#include "util/cpu_topology.h"
#include "crypto/blake2b.h"
#include "crypto/chacha20poly1305.h"
#include "crypto/sha256.h"
#include "crypto/sha3.h"
#include "json/json.h"
/* platform/device_compat.h decomposes a dev_t into major:minor for the sysfs
 * walk below. Windows has no such decomposition (and no realpath), so the
 * whole sysfs-shaped rotational probe is compiled out there and this header
 * would only contribute an unusable major()/minor(). Darwin DOES take this
 * arm — device_compat.h carries a Darwin decomposition, and the probe simply
 * finds no /sys at runtime and reports unknown. */
#if !defined(_WIN32)
#include "platform/device_compat.h"
#endif
#include "util/log_macros.h"
#include "util/crc32c.h"

/* Darwin and Windows have no usable sysconf(_SC_PHYS_PAGES); route those two
 * through the shared total-RAM seam instead of restating the incantation. */
#if defined(__APPLE__) || defined(_WIN32)
#include "platform/system_memory.h"
#endif

#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>
#include <wchar.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#endif
#if defined(__aarch64__) && defined(__APPLE__)
#include <sys/sysctl.h>
#elif defined(__aarch64__) && defined(__linux__)
#include <sys/auxv.h>
#endif

#define HW_PROFILE_BLOCK_ROOT_DEFAULT "/sys/dev/block"
#define HW_PROFILE_ROOT_MAX           256

/* ── Module state ──────────────────────────────────────────────────── */

struct hw_profile_state {
    bool    valid;
    int     online_cores;
    int     physical_cores;
    int64_t ram_bytes;
    struct hw_profile_isa isa;
    bool    rotational;
    bool    rotational_known;
};

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic bool g_inited = false;
static struct hw_profile_state g_state;
static char g_block_root[HW_PROFILE_ROOT_MAX] = HW_PROFILE_BLOCK_ROOT_DEFAULT;

/* ── RAM probe ─────────────────────────────────────────────────────── */

/* Returns 0 for "unknown" — the documented sentinel of
 * hw_profile_ram_bytes(). Every derived tunable already treats a
 * non-positive ram_bytes as "small/unknown host, keep the safe baseline", so
 * an unanswerable host degrades instead of getting an invented figure. */
static int64_t probe_ram_bytes(void)
{
#if defined(__APPLE__) || defined(_WIN32)
    /* _SC_PHYS_PAGES is not in the POSIX base: Windows has no sysconf() at
     * all, and on Darwin it is a compatibility shim rather than the
     * documented total-RAM interface (hw.memsize is). Both go through
     * platform/system_memory.h, which owns the per-OS primitive and returns
     * false when it cannot answer. Do not fall back to a guess on that
     * false. */
    uint64_t bytes = 0;
    if (!platform_system_memory_bytes(&bytes)) return 0;
    if (bytes > (uint64_t)INT64_MAX) return 0;
    return (int64_t)bytes;
#else
    long pages = sysconf(_SC_PHYS_PAGES);
    long page_sz = sysconf(_SC_PAGE_SIZE);
    if (pages <= 0 || page_sz <= 0) return 0;
    if ((uintmax_t)pages > (uintmax_t)INT64_MAX / (uintmax_t)page_sz)
        return 0;
    return (int64_t)pages * (int64_t)page_sz;
#endif
}

/* ── ISA probe ─────────────────────────────────────────────────────── */

static void probe_isa(struct hw_profile_isa *out)
{
    memset(out, 0, sizeof(*out));
#if defined(__x86_64__) || defined(__i386__)
    out->avx2       = __builtin_cpu_supports("avx2");
    out->avx512f    = __builtin_cpu_supports("avx512f");
    out->avx512vl   = __builtin_cpu_supports("avx512vl");
    out->avx512bw   = __builtin_cpu_supports("avx512bw");
    out->avx512dq   = __builtin_cpu_supports("avx512dq");
    out->vpclmulqdq = __builtin_cpu_supports("vpclmulqdq");
    out->gfni       = __builtin_cpu_supports("gfni");
    /* GCC accepts the VAES/SHA names here, while Clang 18 rejects both
     * strings at compile time. Read their architectural leaf bits directly
     * so the same source and exact meaning work with either toolchain. */
    unsigned int eax, ebx, ecx, edx;
    if (__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
        out->vaes = ((ecx >> 9) & 1u) != 0;   /* CPUID.7.0:ECX[9] */
        out->sha_ni = ((ebx >> 29) & 1u) != 0; /* CPUID.7.0:EBX[29] */
    }
#elif defined(__aarch64__) && defined(__APPLE__)
    struct {
        const char *name;
        bool *value;
    } probes[] = {
        { "hw.optional.neon", &out->arm_neon },
        { "hw.optional.arm.FEAT_SHA256", &out->arm_sha256 },
        { "hw.optional.arm.FEAT_SHA3", &out->arm_sha3 },
        { "hw.optional.arm.FEAT_CRC32", &out->arm_crc32 },
        { "hw.optional.arm.FEAT_AES", &out->arm_aes },
    };
    for (size_t i = 0; i < sizeof(probes) / sizeof(probes[0]); i++) {
        int present = 0;
        size_t size = sizeof(present);
        if (sysctlbyname(probes[i].name, &present, &size, NULL, 0) == 0 &&
            size == sizeof(present) && present == 1)
            *probes[i].value = true;
    }
#elif defined(__aarch64__) && defined(__linux__)
    /* Linux arm64 HWCAP bit assignments are kernel ABI. Spell the small
     * relevant set locally so a baseline libc without asm/hwcap.h still
     * builds the same runtime-gated binary. */
    const unsigned long hwcap = getauxval(AT_HWCAP);
    out->arm_neon   = (hwcap & (1UL << 1)) != 0;  /* HWCAP_ASIMD */
    out->arm_aes    = (hwcap & (1UL << 3)) != 0;  /* HWCAP_AES */
    out->arm_sha256 = (hwcap & (1UL << 6)) != 0;  /* HWCAP_SHA2 */
    out->arm_crc32  = (hwcap & (1UL << 7)) != 0;  /* HWCAP_CRC32 */
    out->arm_sha3   = (hwcap & (1UL << 17)) != 0; /* HWCAP_SHA3 */
#endif
}

/* ── Storage-rotational probe ──────────────────────────────────────── */

#if !defined(_WIN32)

static bool sysfs_path_exists_local(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

static bool sysfs_read_line_local(const char *path, char *buf, size_t bufsz)
{
    if (bufsz == 0) return false;
    buf[0] = '\0';
    FILE *f = fopen(path, "r");
    if (!f) return false;
    size_t n = fread(buf, 1, bufsz - 1, f);
    fclose(f);
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
    return n > 0;
}

/* Resolve `dev`'s rotational flag under `block_root` (test seam: normally
 * "/sys/dev/block"). Returns false if the major:minor symlink, its
 * resolved target, or queue/rotational cannot be read — callers treat
 * that as "unknown", never fatal. */
static bool probe_rotational_under(const char *block_root, dev_t dev,
                                   bool *out)
{
    char link[HW_PROFILE_ROOT_MAX + 32];
    int written = snprintf(link, sizeof(link), "%s/%u:%u", block_root,
             platform_device_major(dev), platform_device_minor(dev));
    if (written < 0 || (size_t)written >= sizeof(link)) return false;

    char resolved[PATH_MAX];
    if (!realpath(link, resolved)) return false;

    char partition_marker[sizeof(resolved) + 16];
    written = snprintf(partition_marker, sizeof(partition_marker), "%s/partition",
             resolved);
    if (written < 0 || (size_t)written >= sizeof(partition_marker)) return false;

    char parent[sizeof(resolved)];
    const char *dev_dir = resolved;
    if (sysfs_path_exists_local(partition_marker)) {
        /* This device node is a partition (e.g. nvme0n1p2, sda1) — its
         * own directory has no queue/, only its whole-disk parent does.
         * Strip the last path component to reach the parent. */
        memcpy(parent, resolved, strlen(resolved) + 1);
        char *slash = strrchr(parent, '/');
        if (slash) *slash = '\0';
        dev_dir = parent;
    }

    char rot_path[sizeof(resolved) + 32];
    written = snprintf(rot_path, sizeof(rot_path), "%s/queue/rotational", dev_dir);
    if (written < 0 || (size_t)written >= sizeof(rot_path)) return false;
    char buf[8];
    if (!sysfs_read_line_local(rot_path, buf, sizeof(buf))) return false;
    *out = (buf[0] == '1');
    return true;
}
#else
/* USB bridges, RAID and virtual devices can synthesize a misleading answer.
 * Generic SCSI can also describe an emulated controller. Allow only buses
 * whose reported identity is specific enough to use the seek-penalty bit. */
static bool windows_storage_bus_is_direct(DWORD bus)
{
    return bus == BusTypeAta || bus == BusTypeSata ||
           bus == BusTypeSas || bus == BusTypeNvme;
}

static bool windows_is_guid_char(size_t index, wchar_t c)
{
    if (index == 8 || index == 13 || index == 18 || index == 23)
        return c == L'-';
    return c != L'\0' && wcschr(L"0123456789abcdefABCDEF", c) != NULL;
}

static bool windows_is_drive_root(const wchar_t *path)
{
    bool letter = (path[0] >= L'A' && path[0] <= L'Z') ||
                  (path[0] >= L'a' && path[0] <= L'z');
    return letter && path[1] == L':' && path[2] == L'\\';
}

/* Return the first component after an absolute local root. Keep mounted
 * directory components so GetVolumePathNameW can resolve the actual volume. */
static const wchar_t *windows_datadir_components(const wchar_t *path)
{
    bool extended = wcsncmp(path, L"\\\\?\\", 4) == 0;
    if (extended) path += 4;
    if (windows_is_drive_root(path))
        return path + 3;
    if (!extended || _wcsnicmp(path, L"Volume{", 7) != 0)
        return NULL;
    path += 7;
    for (size_t i = 0; i < 36; i++) {
        if (!windows_is_guid_char(i, path[i]))
            return NULL;
    }
    return path[36] == L'}' && path[37] == L'\\' ? path + 38 : NULL;
}

static bool windows_normalize_datadir(const char *datadir, wchar_t *full_path,
                                      DWORD capacity)
{
    wchar_t path[32768];
    if (!datadir || !*datadir ||
        !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, datadir, -1,
                             path, sizeof(path) / sizeof(*path)))
        return false;

    /* GetVolumePathNameW can resolve an unqualified path to the boot volume. */
    DWORD length = GetFullPathNameW(path, capacity, full_path, NULL);
    if (!length || length >= capacity) return false;
    const wchar_t *component = windows_datadir_components(full_path);
    if (!component) return false;
    for (; *component; component++)
        if (*component < L' ' || wcschr(L"<>:\"|?*/", *component)) return false;
    return true;
}

static HANDLE windows_datadir_volume(const char *datadir)
{
    wchar_t full_path[32768], path[32768], volume[MAX_PATH];
    if (!windows_normalize_datadir(datadir, full_path,
                                   sizeof(full_path) / sizeof(*full_path)))
        return INVALID_HANDLE_VALUE;
    DWORD attributes = GetFileAttributesW(full_path);
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        !(attributes & FILE_ATTRIBUTE_DIRECTORY) ||
        !GetVolumePathNameW(full_path, path, sizeof(path) / sizeof(*path)) ||
        !GetVolumeNameForVolumeMountPointW(path, volume, MAX_PATH))
        return INVALID_HANDLE_VALUE;

    /* Drop the trailing slash so CreateFileW opens the volume device. */
    size_t volume_length = wcslen(volume);
    if (volume_length == 0 || volume[volume_length - 1] != L'\\')
        return INVALID_HANDLE_VALUE;
    volume[volume_length - 1] = L'\0';
    return CreateFileW(volume, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, 0, NULL);
}

static int windows_storage_parse_bus(const STORAGE_DEVICE_DESCRIPTOR *desc,
                                     DWORD received)
{
    if (received < sizeof(*desc) || desc->Version != sizeof(*desc) ||
        desc->Size < sizeof(*desc) || desc->Size > received)
        return -1;
    return (int)desc->BusType;
}

static int windows_storage_parse_penalty(const DEVICE_SEEK_PENALTY_DESCRIPTOR *desc,
                                         DWORD received)
{
    if (received < sizeof(*desc) || desc->Version != sizeof(*desc) ||
        desc->Size < sizeof(*desc) || desc->Size > received ||
        desc->IncursSeekPenalty > 1)
        return -1;
    return desc->IncursSeekPenalty;
}

static int windows_storage_bus(HANDLE volume)
{
    STORAGE_PROPERTY_QUERY query = {
        .PropertyId = StorageDeviceProperty, .QueryType = PropertyStandardQuery,
    };
    union {
        STORAGE_DEVICE_DESCRIPTOR descriptor;
        unsigned char bytes[1024];
    } data = {0};
    DWORD received = 0;
    if (!DeviceIoControl(volume, IOCTL_STORAGE_QUERY_PROPERTY, &query,
                         sizeof(query), &data, sizeof(data), &received, NULL) ||
        received > sizeof(data))
        return -1;
    return windows_storage_parse_bus(&data.descriptor, received);
}

static int windows_storage_seek_penalty(HANDLE volume)
{
    STORAGE_PROPERTY_QUERY query = {
        .PropertyId = StorageDeviceSeekPenaltyProperty,
        .QueryType = PropertyStandardQuery,
    };
    DEVICE_SEEK_PENALTY_DESCRIPTOR desc = {0};
    DWORD received = 0;
    if (!DeviceIoControl(volume, IOCTL_STORAGE_QUERY_PROPERTY, &query,
                         sizeof(query), &desc, sizeof(desc), &received, NULL) ||
        received > sizeof(desc))
        return -1;
    return windows_storage_parse_penalty(&desc, received);
}

static bool windows_storage_rotational(int bus, int penalty, bool *out)
{
    bool known = bus >= 0 && windows_storage_bus_is_direct((DWORD)bus) && penalty >= 0;
    *out = known && penalty != 0;
    return known;
}

static bool probe_windows_datadir_rotational(const char *datadir, bool *out)
{
    HANDLE volume = windows_datadir_volume(datadir);
    int bus = -1, penalty = -1;
    if (volume != INVALID_HANDLE_VALUE) {
        bus = windows_storage_bus(volume);
        if (bus >= 0 && windows_storage_bus_is_direct((DWORD)bus))
            penalty = windows_storage_seek_penalty(volume);
        CloseHandle(volume);
    }
    return windows_storage_rotational(bus, penalty, out);
}

#ifdef ZCL_TESTING
bool hw_profile_windows_path_for_testing(const char *datadir, wchar_t *path,
                                         unsigned long capacity)
{
    return windows_normalize_datadir(datadir, path, capacity);
}

bool hw_profile_windows_storage_for_testing(const void *device, unsigned long device_bytes,
                                            const void *seek, unsigned long seek_bytes,
                                            bool *rotational)
{
    return windows_storage_rotational(windows_storage_parse_bus(device, device_bytes),
                                      windows_storage_parse_penalty(seek, seek_bytes),
                                      rotational);
}
#endif
#endif

static bool probe_datadir_rotational(const char *block_root,
                                     const char *datadir, bool *out)
{
#if defined(_WIN32)
    (void)block_root;
    return probe_windows_datadir_rotational(datadir, out);
#else
    if (!block_root || !*block_root || !datadir || !*datadir || !out) return false;
    struct stat st;
    if (stat(datadir, &st) != 0) return false;
    return probe_rotational_under(block_root, st.st_dev, out);
#endif
}

/* ── Lifecycle ─────────────────────────────────────────────────────── */

bool hw_profile_init(const char *datadir)
{
    if (atomic_load(&g_inited)) return g_state.valid;

    pthread_mutex_lock(&g_lock);
    if (atomic_load(&g_inited)) {
        pthread_mutex_unlock(&g_lock);
        return g_state.valid;
    }

    struct hw_profile_state st;
    memset(&st, 0, sizeof(st));

    cpu_topology_init();
    st.online_cores = cpu_topology_logical_cpus();
    st.physical_cores = cpu_topology_physical_cores();
    st.ram_bytes = probe_ram_bytes();
    probe_isa(&st.isa);

    bool rot = false;
    char block_root_copy[HW_PROFILE_ROOT_MAX];
    memcpy(block_root_copy, g_block_root, sizeof(block_root_copy));
    st.rotational_known = probe_datadir_rotational(block_root_copy, datadir,
                                                    &rot);
    st.rotational = st.rotational_known && rot;

    st.valid = st.online_cores > 0;

    g_state = st;
    atomic_store(&g_inited, true);
    pthread_mutex_unlock(&g_lock);

    if (!g_state.valid) {
        LOG_FAIL("hw_profile",
                 "init: cpu_topology reported zero online cores");
    }
    return true;
}

#ifdef ZCL_TESTING
void hw_profile_reset_for_testing(void)
{
    pthread_mutex_lock(&g_lock);
    memset(&g_state, 0, sizeof(g_state));
    atomic_store(&g_inited, false);
    pthread_mutex_unlock(&g_lock);
}

void hw_profile_set_block_root_for_testing(const char *root)
{
    pthread_mutex_lock(&g_lock);
    if (!root) root = HW_PROFILE_BLOCK_ROOT_DEFAULT;
    size_t len = strlen(root);
    /* Reject an overlong root rather than probing a different, truncated path. */
    g_block_root[0] = '\0';
    if (len < sizeof(g_block_root))
        memcpy(g_block_root, root, len + 1);
    pthread_mutex_unlock(&g_lock);
}
#endif

/* ── Queries ───────────────────────────────────────────────────────── */

int hw_profile_online_cores(void)
{
    hw_profile_init(NULL);
    return g_state.online_cores;
}

int hw_profile_physical_cores(void)
{
    hw_profile_init(NULL);
    return g_state.physical_cores;
}

int64_t hw_profile_ram_bytes(void)
{
    hw_profile_init(NULL);
    return g_state.ram_bytes;
}

enum hw_profile_ram_class hw_profile_ram_class_of(int64_t ram_bytes)
{
    int64_t gib = ram_bytes / (1024LL * 1024 * 1024);
    if (gib < 8) return HW_PROFILE_RAM_LOW;
    if (gib < 32) return HW_PROFILE_RAM_MEDIUM;
    return HW_PROFILE_RAM_HIGH;
}

const struct hw_profile_isa *hw_profile_isa(void)
{
    hw_profile_init(NULL);
    return &g_state.isa;
}

bool hw_profile_datadir_rotational(bool *known)
{
    hw_profile_init(NULL);
    if (known) *known = g_state.rotational_known;
    return g_state.rotational;
}

bool hw_profile_l3_asymmetric(void)
{
    cpu_topology_init();
    int domains = cpu_topology_l3_domains();
    if (domains <= 1) return false;

    int64_t first_size = -1;
    for (int i = 0; i < domains; i++) {
        struct cpu_topology_domain d;
        if (!cpu_topology_domain_at(i, &d)) continue;
        if (first_size < 0) {
            first_size = d.l3_size_bytes;
        } else if (d.l3_size_bytes != first_size) {
            return true;
        }
    }
    return false;
}

int hw_profile_large_l3_domain(void)
{
    if (!hw_profile_l3_asymmetric()) return -1;

    cpu_topology_init();
    int domains = cpu_topology_l3_domains();
    int best = -1;
    int64_t best_size = -1;
    for (int i = 0; i < domains; i++) {
        struct cpu_topology_domain d;
        if (!cpu_topology_domain_at(i, &d)) continue;
        if (d.l3_size_bytes > best_size) {
            best_size = d.l3_size_bytes;
            best = d.id;
        }
    }
    return best;
}

/* ── Derived tunables ──────────────────────────────────────────────── */

#define HW_PROFILE_CACHE_KIB_DEFAULT_FLOOR   (16 * 1024)          /* 16 MiB */
#define HW_PROFILE_CACHE_KIB_DEFAULT_CEIL    (1024 * 1024)        /* 1 GiB */
#define HW_PROFILE_CACHE_KIB_RAM_DIVISOR     (32 * 1024)          /* ~1/32 RAM */

int64_t hw_profile_sqlite_cache_kib(int64_t ram_bytes, int64_t floor_kib,
                                    int64_t ceiling_kib)
{
    if (floor_kib <= 0) floor_kib = HW_PROFILE_CACHE_KIB_DEFAULT_FLOOR;
    if (ceiling_kib <= 0) ceiling_kib = HW_PROFILE_CACHE_KIB_DEFAULT_CEIL;
    if (ceiling_kib < floor_kib) ceiling_kib = floor_kib;

    if (ram_bytes <= 0) return floor_kib;

    int64_t kib = ram_bytes / HW_PROFILE_CACHE_KIB_RAM_DIVISOR;
    if (kib < floor_kib) kib = floor_kib;
    if (kib > ceiling_kib) kib = ceiling_kib;
    return kib;
}

#define HW_PROFILE_MMAP_BYTES_DEFAULT_FLOOR  (64LL * 1024 * 1024)   /* 64 MiB */
#define HW_PROFILE_MMAP_BYTES_DEFAULT_CEIL   (2LL * 1024 * 1024 * 1024) /* 2 GiB */
#define HW_PROFILE_MMAP_BYTES_RAM_DIVISOR    16                     /* ~1/16 RAM */

int64_t hw_profile_sqlite_mmap_bytes(int64_t ram_bytes, int64_t floor_bytes,
                                     int64_t ceiling_bytes)
{
    if (floor_bytes <= 0) floor_bytes = HW_PROFILE_MMAP_BYTES_DEFAULT_FLOOR;
    if (ceiling_bytes <= 0) ceiling_bytes = HW_PROFILE_MMAP_BYTES_DEFAULT_CEIL;
    if (ceiling_bytes < floor_bytes) ceiling_bytes = floor_bytes;

    if (ram_bytes <= 0) return 0;

    int64_t bytes = ram_bytes / HW_PROFILE_MMAP_BYTES_RAM_DIVISOR;
    if (bytes < floor_bytes) bytes = floor_bytes;
    if (bytes > ceiling_bytes) bytes = ceiling_bytes;
    return bytes;
}

#define HW_PROFILE_VERIFY_WORKERS_MIN 2
#define HW_PROFILE_VERIFY_WORKERS_MAX 4

int hw_profile_verify_workers(int physical_cores)
{
    if (physical_cores < 1) physical_cores = 1;
    int workers = physical_cores / 2;
    if (workers < HW_PROFILE_VERIFY_WORKERS_MIN)
        workers = HW_PROFILE_VERIFY_WORKERS_MIN;
    if (workers > HW_PROFILE_VERIFY_WORKERS_MAX)
        workers = HW_PROFILE_VERIFY_WORKERS_MAX;
    return workers;
}

#define HW_PROFILE_SCRIPT_BATCH_LOW_RAM_CAP        10000
#define HW_PROFILE_SCRIPT_BATCH_RAM_THRESHOLD_MB   8192

int hw_profile_script_batch_cap(int64_t ram_bytes)
{
    int64_t ram_mb = ram_bytes > 0 ? ram_bytes / (1024 * 1024) : 0;
    if (ram_mb > 0 && ram_mb < HW_PROFILE_SCRIPT_BATCH_RAM_THRESHOLD_MB)
        return HW_PROFILE_SCRIPT_BATCH_LOW_RAM_CAP;
    return 0; /* unlimited */
}

/* +1x baseline per this many GiB of RAM; cores cap the same multiplier at
 * 1x per 4 physical cores; overall ceiling 8x baseline; floor = baseline. */
#define HW_PROFILE_DRAIN_BATCH_RAM_PER_MULT_GIB 16
#define HW_PROFILE_DRAIN_BATCH_MAX_MULT         8
#define HW_PROFILE_DRAIN_BATCH_MIN_CORES        4
#define HW_PROFILE_DRAIN_BATCH_CORES_PER_MULT   4

int hw_profile_drain_batch(int64_t ram_bytes, int physical_cores, int baseline)
{
    if (baseline < 1) baseline = 1;
    if (ram_bytes <= 0 || physical_cores < HW_PROFILE_DRAIN_BATCH_MIN_CORES)
        return baseline; /* floor — small/unknown host keeps the safe baseline */

    int64_t ram_gib = ram_bytes / (1024LL * 1024 * 1024);
    int64_t mult = 1 + ram_gib / HW_PROFILE_DRAIN_BATCH_RAM_PER_MULT_GIB;
    if (mult > HW_PROFILE_DRAIN_BATCH_MAX_MULT)
        mult = HW_PROFILE_DRAIN_BATCH_MAX_MULT;

    /* Cores independently cap the multiplier (constant in ram_bytes, so the
     * result stays monotone non-decreasing in RAM): don't hand a 4-core box an
     * 8x batch just because it has a lot of RAM. */
    int64_t core_cap = physical_cores / HW_PROFILE_DRAIN_BATCH_CORES_PER_MULT;
    if (core_cap < 1) core_cap = 1;
    if (mult > core_cap) mult = core_cap;

    int64_t batch = (int64_t)baseline * mult;
    if (batch < baseline) batch = baseline;
    if (batch > (int64_t)baseline * HW_PROFILE_DRAIN_BATCH_MAX_MULT)
        batch = (int64_t)baseline * HW_PROFILE_DRAIN_BATCH_MAX_MULT;
    /* Saturate before narrowing so a large baseline retains its floor. */
    if (batch > INT_MAX) batch = INT_MAX;
    return (int)batch;
}

/* Runtime opt-in gate. Default OFF: the fold's drain cadence is unchanged. */
static _Atomic bool g_derive_drain_batch = false;

void hw_profile_set_derive_drain_batch(bool on)
{
    atomic_store(&g_derive_drain_batch, on);
}

bool hw_profile_derive_drain_batch_enabled(void)
{
    return atomic_load(&g_derive_drain_batch);
}

int hw_profile_drain_batch_effective(int baseline)
{
    if (!atomic_load(&g_derive_drain_batch))
        return baseline; /* lever OFF (default): compiled baseline, no change */
    return hw_profile_drain_batch(hw_profile_ram_bytes(),
                                  hw_profile_physical_cores(), baseline);
}

/* ── Reducer pinning ───────────────────────────────────────────────── */

bool hw_profile_pin_reducer_thread(pthread_t thread)
{
    if (!hw_profile_l3_asymmetric()) {
        LOG_WARN("hw_profile",
                 "pin_reducer_thread: no asymmetric L3 CCDs detected "
                 "(l3_domains=%d); leaving reducer thread unpinned",
                 cpu_topology_l3_domains());
        return false;
    }

    int domain = hw_profile_large_l3_domain();
    int cpus[CPU_TOPOLOGY_MAX_CPUS];
    int n = cpu_topology_largest_l3_domain_cpus(cpus, CPU_TOPOLOGY_MAX_CPUS);

    char cpuset_str[512];
    size_t pos = 0;
    cpuset_str[0] = '\0';
    for (int i = 0; i < n; i++) {
        int written = snprintf(cpuset_str + pos,
                               pos < sizeof(cpuset_str) ? sizeof(cpuset_str) - pos : 0,
                               "%s%d", i ? "," : "", cpus[i]);
        if (written >= 0 && (size_t)written < sizeof(cpuset_str) - pos)
            pos += (size_t)written;
        else {
            cpuset_str[pos] = '\0'; /* Discard an incomplete CPU number. */
            break;
        }
    }

    bool ok = cpu_topology_pin_thread(thread, domain);
    if (ok) {
        LOG_WARN("hw_profile",
                 "pin_reducer_thread: pinned reducer thread to L3 domain %d "
                 "(large-L3 CCD) cpuset=[%s]", domain, cpuset_str);
    } else {
        LOG_WARN("hw_profile",
                 "pin_reducer_thread: cpu_topology_pin_thread failed for "
                 "domain %d cpuset=[%s]; reducer thread left unpinned",
                 domain, cpuset_str);
    }
    return ok;
}

/* ── Introspection ─────────────────────────────────────────────────── */

static const char *ram_class_name(enum hw_profile_ram_class cls)
{
    switch (cls) {
        case HW_PROFILE_RAM_LOW:    return "low";
        case HW_PROFILE_RAM_MEDIUM: return "medium";
        case HW_PROFILE_RAM_HIGH:   return "high";
        default:                    return "unknown";
    }
}

bool hw_profile_dump_state_json(struct json_value *out, const char *key)
{
    (void)key;
    if (!out) return false;
    hw_profile_init(NULL);
    json_set_object(out);

    json_push_kv_int(out, "online_cores", g_state.online_cores);
    json_push_kv_int(out, "physical_cores", g_state.physical_cores);
    json_push_kv_int(out, "ram_bytes", g_state.ram_bytes);
    json_push_kv_str(out, "ram_class",
                     ram_class_name(hw_profile_ram_class_of(g_state.ram_bytes)));

    struct json_value isa;
    json_init(&isa);
    json_set_object(&isa);
    json_push_kv_bool(&isa, "avx2", g_state.isa.avx2);
    json_push_kv_bool(&isa, "avx512f", g_state.isa.avx512f);
    json_push_kv_bool(&isa, "avx512vl", g_state.isa.avx512vl);
    json_push_kv_bool(&isa, "avx512bw", g_state.isa.avx512bw);
    json_push_kv_bool(&isa, "avx512dq", g_state.isa.avx512dq);
    json_push_kv_bool(&isa, "vpclmulqdq", g_state.isa.vpclmulqdq);
    json_push_kv_bool(&isa, "vaes", g_state.isa.vaes);
    json_push_kv_bool(&isa, "gfni", g_state.isa.gfni);
    json_push_kv_bool(&isa, "sha_ni", g_state.isa.sha_ni);
    json_push_kv_bool(&isa, "arm_neon", g_state.isa.arm_neon);
    json_push_kv_bool(&isa, "arm_sha256", g_state.isa.arm_sha256);
    json_push_kv_bool(&isa, "arm_sha3", g_state.isa.arm_sha3);
    json_push_kv_bool(&isa, "arm_crc32", g_state.isa.arm_crc32);
    json_push_kv_bool(&isa, "arm_aes", g_state.isa.arm_aes);
    /* The CPUID capability above is NOT the same claim as "the node is using
     * it". These two disagreed silently for the whole life of the -v3 build
     * (SHA-NI was compiled out by `#ifdef __SHA__`), so report the transform
     * actually installed right next to the capability bit. */
    json_push_kv_str(&isa, "sha256_transform", sha256_implementation());
    json_push_kv_str(&isa, "equihash_blake2b_batch",
                     equihash_blake2b_batch_implementation());
    json_push_kv_str(&isa, "crc32c_transform", zcl_crc32c_impl_name());
    json_push_kv_bool(&isa, "keccak_x4_available", keccak_x4_available());
    struct json_value chacha20;
    json_init(&chacha20);
    json_set_object(&chacha20);
    bool chacha_compiled = chacha20_vector4_compiled();
    bool chacha_cpu_capable = false;
#if defined(__aarch64__)
    chacha_cpu_capable = chacha_compiled && g_state.isa.arm_neon;
#elif defined(__x86_64__) || defined(_M_X64)
    /* The current x86 vector arm is SSE2, an x86-64 ABI baseline. Do not
     * reuse this rule if that arm later changes to an optional extension. */
    chacha_cpu_capable = chacha_compiled;
#endif
    json_push_kv_bool(&chacha20, "compiled", chacha_compiled);
    json_push_kv_bool(&chacha20, "cpu_capable", chacha_cpu_capable);
    json_push_kv_bool(&chacha20, "kat_usable",
                      chacha20_vector4_available());
    json_push_kv_bool(&chacha20, "auto_selected",
                      chacha20_auto_uses_vector4());
    json_push_kv_str(&chacha20, "active_transform",
                     chacha20_implementation());
    json_push_kv(&isa, "chacha20_vector4", &chacha20);
    json_free(&chacha20);
    json_push_kv(out, "isa", &isa);
    json_free(&isa);

    struct json_value storage;
    json_init(&storage);
    json_set_object(&storage);
    json_push_kv_bool(&storage, "rotational_known", g_state.rotational_known);
    json_push_kv_bool(&storage, "rotational", g_state.rotational);
    json_push_kv(out, "storage", &storage);
    json_free(&storage);

    bool asymmetric = hw_profile_l3_asymmetric();
    struct json_value l3;
    json_init(&l3);
    json_set_object(&l3);
    json_push_kv_int(&l3, "domain_count", cpu_topology_l3_domains());
    json_push_kv_bool(&l3, "asymmetric", asymmetric);
    json_push_kv_int(&l3, "large_domain_id", hw_profile_large_l3_domain());
    json_push_kv(out, "l3", &l3);
    json_free(&l3);

    struct json_value derived;
    json_init(&derived);
    json_set_object(&derived);
    json_push_kv_int(&derived, "verify_workers",
                     hw_profile_verify_workers(g_state.physical_cores));
    json_push_kv_int(&derived, "script_batch_cap",
                     hw_profile_script_batch_cap(g_state.ram_bytes));
    json_push_kv_int(&derived, "sqlite_node_db_cache_kib",
                     hw_profile_sqlite_cache_kib(g_state.ram_bytes,
                                                 16 * 1024, 64 * 1024));
    json_push_kv_int(&derived, "sqlite_node_db_mmap_bytes",
                     hw_profile_sqlite_mmap_bytes(g_state.ram_bytes,
                                                  64LL * 1024 * 1024,
                                                  256LL * 1024 * 1024));
    json_push_kv_int(&derived, "sqlite_progress_db_cache_kib",
                     hw_profile_sqlite_cache_kib(g_state.ram_bytes, 0, 0));
    json_push_kv_int(&derived, "sqlite_progress_db_mmap_bytes",
                     hw_profile_sqlite_mmap_bytes(g_state.ram_bytes, 0, 0));
    json_push_kv_bool(&derived, "derive_drain_batch_enabled",
                      hw_profile_derive_drain_batch_enabled());
    json_push_kv_int(&derived, "reducer_drain_batch_1000",
                     hw_profile_drain_batch(g_state.ram_bytes,
                                            g_state.physical_cores, 1000));
    json_push_kv_int(&derived, "header_drain_batch_100",
                     hw_profile_drain_batch(g_state.ram_bytes,
                                            g_state.physical_cores, 100));
    json_push_kv(out, "derived", &derived);
    json_free(&derived);

    json_push_kv_bool(out, "pin_reducer_available", asymmetric);

    diag_push_health(out, g_state.valid,
                     g_state.valid ? "" : "hw profile probe produced no "
                                           "usable core count");
    return true;
}
