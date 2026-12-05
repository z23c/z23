/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: fleet.vitals.read - measure THIS machine now and say so.
 *
 * Read-only and local. It shares fleet.vitals.sample's measurement
 * (zcl_fleet_host_snapshot) and adds the 5 and 15 minute load, disk total
 * and used, and a short CPU utilization sample.
 * It appends no ledger row and writes no file. A fact this platform cannot
 * give is JSON null, never zero.
 *
 * OUTPUT (zcl.fleet_vitals_read.v1)
 *   schema, host (hostname, at most 64 bytes), arch (the canonical CPU
 *   architecture dev.fleet.job's required_arch compares: uname(2)'s own
 *   machine spelling with amd64 folded to x86_64, the one alias the
 *   platform vocabulary folds; JSON null when the box cannot name one),
 *   cpus, load1_centi,
 *   load5_centi, load15_centi, mem_total_mib, mem_avail_mib, mem_used_mib,
 *   disk_total_mib, disk_used_mib, disk_free_mib (the home filesystem; free
 *   is what an unprivileged user may use, used is total minus free),
 *   uptime_s (whole-machine uptime), jobs_running, jobs_queued,
 *   cpu_busy_pct (whole-host busy percent over a short counter interval),
 *   cpu_idle_pct (the complement of cpu_busy_pct),
 *   sample_age_ms (monotonic milliseconds since the second snapshot),
 *   gpu_count, gpu_available, gpu_vendor, gpu_vram_mb (JSON null when the
 *   probe has no positive VRAM byte count). All three CPU sample fields
 *   are null when unavailable. */

/* Z23_TOOL_V1
{
  "profile": "readonly-local-v1",
  "path": "fleet.vitals.read",
  "parent": "fleet.vitals",
  "handler": "zcl_native_handle_fleet_vitals_read",
  "summary": "Measure this box now: load, memory, disk and uptime",
  "semantics": [
    "Measures this machine once through the same platform seam that ",
    "fleet.vitals.sample uses and reports load 1/5/15, cpu count, memory ",
    "total/available/used, home-filesystem disk total/used/free and uptime. ",
    "A fact this platform cannot measure is null, never zero. It appends no ",
    "ledger row, writes no file and contacts no peer."
  ],
  "input_schema": "zcl.command.empty_input.v1",
  "output_schema": "zcl.fleet_vitals_read.v1",
  "input_keys": [],
  "example": "z23 fleet vitals read",
  "tags": ["fleet", "vitals", "read", "load", "memory", "disk"],
  "authority": "operator",
  "budget_bytes": 4096,
  "latency": "instant",
  "cost": "tiny",
  "test_group": "fleet_vitals_read"
}
*/

#define _DEFAULT_SOURCE 1 /* getloadavg */

#include "command/native_command.h"
#include "command/native_fleet.h"

#include "json/json.h"
#include "platform/disk_space.h"
#include "platform/os_proc.h"
#include "platform/time_compat.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if !defined(_WIN32)
#include <sys/utsname.h>
#include <unistd.h>
#endif
#if defined(__linux__)
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#endif

#define MIB UINT64_C(1048576)

static void vitals_gpu_clear(struct zcl_fleet_vitals_now *out)
{
    out->gpu_count = 0;
    out->gpu_available = false;
    snprintf(out->gpu_vendor, sizeof out->gpu_vendor, "none");
    out->gpu_vram_mb = -1;
}

#if defined(__linux__)
enum { VITALS_GPU_KEEP = 64, VITALS_GPU_SCAN = 4096, VITALS_GPU_INDEX_MAX = 1000000 };

struct vitals_gpu_ids {
    int id[VITALS_GPU_KEEP];
    int n;
};

struct vitals_gpu_acc {
    int count;
    bool mixed;
    bool vram_known;
    bool vram_saturate;
    uint64_t vram_mib;
    char vendor[16];
};

static bool vitals_gpu_root_sane(const char *root)
{
    size_t n;
    if (!root || root[0] != '/')
        return false;
    n = strlen(root);
    if (n < 1 || n > 400)
        return false;
    return strstr(root, "..") == NULL;
}

static bool vitals_gpu_number(const char *text, int *index)
{
    char *end = NULL;
    unsigned long value;
    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value > (unsigned long)VITALS_GPU_INDEX_MAX)
        return false;
    *index = (int)value;
    return true;
}

/* card plus digits only. card0 is the sole leading-zero name, so card0-DP-1,
 * card00 and renderD128 never become a path component. */
static bool vitals_gpu_card_index(const char *name, int *index)
{
    const char *tail;
    if (!name || strncmp(name, "card", 4) != 0)
        return false;
    tail = name + 4;
    if (tail[0] == '0') {
        if (tail[1] != '\0')
            return false;
        *index = 0;
        return true;
    }
    if (tail[0] < '1' || tail[0] > '9')
        return false;
    return vitals_gpu_number(tail, index);
}

static bool vitals_gpu_has(const struct vitals_gpu_ids *ids, int id)
{
    int i;
    for (i = 0; i < ids->n; ++i)
        if (ids->id[i] == id)
            return true;
    return false;
}

static int vitals_gpu_max_at(const struct vitals_gpu_ids *ids)
{
    int at = 0;
    int i;
    for (i = 1; i < ids->n; ++i)
        if (ids->id[i] > ids->id[at])
            at = i;
    return at;
}

/* Keep the lowest 64 card indexes so a large directory stays deterministic. */
static void vitals_gpu_insert(struct vitals_gpu_ids *ids, int id)
{
    int at;
    if (vitals_gpu_has(ids, id))
        return;
    if (ids->n < VITALS_GPU_KEEP) {
        ids->id[ids->n++] = id;
        return;
    }
    at = vitals_gpu_max_at(ids);
    if (id < ids->id[at])
        ids->id[at] = id;
}

static void vitals_gpu_sort(struct vitals_gpu_ids *ids)
{
    int i;
    for (i = 1; i < ids->n; ++i) {
        int value = ids->id[i];
        int j = i;
        while (j > 0 && ids->id[j - 1] > value) {
            ids->id[j] = ids->id[j - 1];
            --j;
        }
        ids->id[j] = value;
    }
}

static void vitals_gpu_collect(const char *root, struct vitals_gpu_ids *ids)
{
    DIR *dir = opendir(root);
    int seen = 0;
    if (!dir)
        return;
    while (seen < VITALS_GPU_SCAN) {
        struct dirent *ent = readdir(dir);
        int index = 0;
        if (!ent)
            break;
        seen++;
        if (vitals_gpu_card_index(ent->d_name, &index))
            vitals_gpu_insert(ids, index);
    }
    closedir(dir);
}

static bool vitals_gpu_file(char *out, size_t cap, const char *root, int index, const char *leaf)
{
    int n = snprintf(out, cap, "%s/card%d/%s", root, index, leaf);
    return n > 0 && (size_t)n < cap;
}

/* The final component is not followed, so a vendor symlink is not a device.
 * O_NONBLOCK keeps a FIFO from blocking in open, and the regular-file check
 * refuses that FIFO before any read. */
static bool vitals_gpu_read_text(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat st;
    size_t used = 0;
    if (fd < 0)
        return false;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return false;
    }
    while (used + 1 < cap) {
        ssize_t n = read(fd, buf + used, cap - 1 - used);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            (void)close(fd);
            return false;
        }
        if (n == 0)
            break;
        used += (size_t)n;
    }
    if (close(fd) != 0)
        return false;
    buf[used] = '\0';
    return used > 0 && used + 1 < cap;
}

static bool vitals_gpu_hex_id(const char *text, unsigned long *id)
{
    const char *p = text;
    char *end = NULL;
    unsigned long value;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        p += 2;
    if (*p == '\0')
        return false;
    errno = 0;
    value = strtoul(p, &end, 16);
    if (errno != 0 || end == p || value > 0xfffful)
        return false;
    if (*end != '\n' || end[1] != '\0')
        return false;
    *id = value;
    return true;
}

static const char *vitals_gpu_vendor_id(unsigned long id)
{
    if (id == 0x10deul)
        return "nvidia";
    if (id == 0x1002ul)
        return "amd";
    if (id == 0x8086ul)
        return "intel";
    return "other";
}

static bool vitals_gpu_parse_bytes(const char *text, uint64_t *bytes)
{
    char *end = NULL;
    unsigned long long value;
    errno = 0;
    if (text[0] < '0' || text[0] > '9')
        return false;
    value = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\n' || end[1] != '\0')
        return false;
    *bytes = (uint64_t)value;
    return true;
}

static void vitals_gpu_note_vendor(struct vitals_gpu_acc *acc, const char *vendor)
{
    if (acc->count == 0) {
        snprintf(acc->vendor, sizeof acc->vendor, "%s", vendor);
        return;
    }
    if (strcmp(acc->vendor, vendor) != 0)
        acc->mixed = true;
}

static void vitals_gpu_add_vram(struct vitals_gpu_acc *acc, uint64_t bytes)
{
    uint64_t mib;
    if (bytes == 0)
        return;
    mib = bytes / MIB;
    acc->vram_known = true;
    if (acc->vram_saturate || mib == 0)
        return;
    if (mib > (uint64_t)INT64_MAX - acc->vram_mib) {
        acc->vram_saturate = true;
        acc->vram_mib = (uint64_t)INT64_MAX;
        return;
    }
    acc->vram_mib += mib;
}

static bool vitals_gpu_take(const char *root, int index, struct vitals_gpu_acc *acc)
{
    char path[512];
    char text[48];
    unsigned long id = 0;
    uint64_t bytes = 0;
    if (!vitals_gpu_file(path, sizeof path, root, index, "device/vendor"))
        return false;
    if (!vitals_gpu_read_text(path, text, sizeof text))
        return false;
    if (!vitals_gpu_hex_id(text, &id))
        return false;
    vitals_gpu_note_vendor(acc, vitals_gpu_vendor_id(id));
    acc->count++;
    if (!vitals_gpu_file(path, sizeof path, root, index, "device/mem_info_vram_total"))
        return true;
    if (!vitals_gpu_read_text(path, text, sizeof text) || !vitals_gpu_parse_bytes(text, &bytes))
        return true;
    vitals_gpu_add_vram(acc, bytes);
    return true;
}

static void vitals_gpu_finish(struct zcl_fleet_vitals_now *out, const struct vitals_gpu_acc *acc)
{
    const char *vendor = "none";
    out->gpu_count = acc->count;
    out->gpu_available = acc->count > 0;
    if (acc->count > 0)
        vendor = acc->mixed ? "mixed" : acc->vendor;
    snprintf(out->gpu_vendor, sizeof out->gpu_vendor, "%s", vendor);
    if (acc->vram_known)
        out->gpu_vram_mb = acc->vram_saturate ? INT64_MAX : (int64_t)acc->vram_mib;
}

static void vitals_gpu_apply(struct zcl_fleet_vitals_now *out, const char *root)
{
    struct vitals_gpu_ids ids;
    struct vitals_gpu_acc acc;
    int i;
    if (!vitals_gpu_root_sane(root))
        return;
    memset(&ids, 0, sizeof ids);
    memset(&acc, 0, sizeof acc);
    vitals_gpu_collect(root, &ids);
    vitals_gpu_sort(&ids);
    for (i = 0; i < ids.n; ++i)
        (void)vitals_gpu_take(root, ids.id[i], &acc);
    vitals_gpu_finish(out, &acc);
}
#endif

void zcl_fleet_vitals_gpu_probe(struct zcl_fleet_vitals_now *out, const char *drm_root)
{
    if (!out)
        return;
    vitals_gpu_clear(out);
#if defined(__linux__)
    vitals_gpu_apply(out, drm_root && drm_root[0] ? drm_root : "/sys/class/drm");
#else
    (void)drm_root;
#endif
}

static void vitals_home(char *out, size_t cap)
{
    const char *home = getenv("HOME");
    if (home && home[0] == '/' && strlen(home) < cap)
        snprintf(out, cap, "%s", home);
    else
        snprintf(out, cap, "%s", "/");
}

/* ── canonical host architecture ───────────────────────────────────────── */

/* One arch byte: the token charset dev.fleet.job's fj_token allows. */
static bool vitals_arch_byte(unsigned char c)
{
    switch (c) {
    case '_':
    case '-':
    case '.':
        return true;
    default:
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9');
    }
}

/* A canonical arch string is the strict token subset fleet.vitals keeps:
 * non-empty, at most 63 bytes, no leading hyphen, and only letters,
 * digits, '_', '-' and '.' — a subset compatible with dev.fleet.job's
 * fj_place_arch, whose own acceptance is wider: any non-empty JSON string
 * of at most 63 bytes, taken verbatim with no charset or hyphen rule. A
 * row carrying this clean token is never refused as a malformed
 * candidate. */
bool zcl_fleet_vitals_arch_clean(const char *text);
bool zcl_fleet_vitals_arch_clean(const char *text)
{
    size_t n, i;
    if (!text || !text[0] || text[0] == '-')
        return false;
    n = strlen(text);
    if (n > 63)
        return false;
    for (i = 0; i < n; ++i)
        if (!vitals_arch_byte((unsigned char)text[i]))
            return false;
    return true;
}

/* This box's canonical CPU architecture: the exact string dev.fleet.job's
 * required_arch compares. It is uname(2)'s machine spelling with amd64
 * folded to x86_64 — the one alias the platform vocabulary already folds
 * (front_door_platform.c) — so Apple silicon stays arm64 and Linux stays
 * aarch64: those name two platform families, not one machine. A box whose
 * architecture cannot be named gets "" (JSON null, never a guess). Pure
 * C23, no subprocess: uname(2) on POSIX, the compiler's target spelling
 * otherwise. */
void zcl_fleet_vitals_arch(char *out, size_t cap);
void zcl_fleet_vitals_arch(char *out, size_t cap)
{
    static const char compiled[] =
#if defined(__x86_64__) || defined(__amd64__) || defined(_M_X64)
        "x86_64"
#elif defined(__APPLE__) && (defined(__aarch64__) || defined(_M_ARM64))
        "arm64"
#elif defined(__aarch64__) || defined(_M_ARM64)
        "aarch64"
#elif defined(__riscv) && (__riscv_xlen == 64)
        "riscv64"
#elif defined(__arm__) || defined(_M_ARM)
        "arm"
#elif defined(__i386__) || defined(_M_IX86)
        "i386"
#else
        ""
#endif
    ;
    out[0] = '\0';
#if !defined(_WIN32)
    {
        struct utsname u;
        if (uname(&u) == 0 && u.machine[0]) {
            const char *machine = strcmp(u.machine, "amd64") == 0 ? "x86_64" : u.machine;
            if (zcl_fleet_vitals_arch_clean(machine) && strlen(machine) < cap) {
                (void)snprintf(out, cap, "%s", machine);
                return;
            }
        }
    }
#endif
    if (compiled[0] && strlen(compiled) < cap)
        (void)snprintf(out, cap, "%s", compiled);
}

static void vitals_load(struct zcl_fleet_vitals_now *out)
{
    out->load5_centi = out->load15_centi = -1;
#if !defined(_WIN32)
    double avg[3];
    if (getloadavg(avg, 3) == 3 && avg[1] >= 0 && avg[2] >= 0) {
        out->load5_centi = (int64_t)(avg[1] * 100.0);
        out->load15_centi = (int64_t)(avg[2] * 100.0);
    }
#endif
}

void zcl_fleet_vitals_measure(struct zcl_fleet_vitals_now *out)
{
    char home[512];
    int64_t v[ZCL_FLEET_HOST_N];
    bool p[ZCL_FLEET_HOST_N];
    memset(out, 0, sizeof *out);
    vitals_home(home, sizeof home);
    zcl_fleet_host_snapshot(home, v, p);
    out->cpus = p[1] ? v[1] : -1;
    out->load1_centi = p[0] ? v[0] : -1;
    vitals_load(out);
    out->mem_total_mib = p[4] ? v[4] : -1;
    out->mem_used_mib = p[3] ? v[3] : -1;
    out->mem_avail_mib = p[3] && p[4] ? v[4] - v[3] : -1;
    out->uptime_s = os_proc_system_uptime_seconds();
    out->jobs_running = out->jobs_queued = -1;
    out->disk_total_mib = out->disk_used_mib = out->disk_free_mib = -1;
    uint64_t avail = 0, total = 0;
    if (platform_disk_space(home, &avail, &total) && total >= avail) {
        out->disk_total_mib = (int64_t)(total / MIB);
        out->disk_free_mib = (int64_t)(avail / MIB);
        out->disk_used_mib = (int64_t)((total - avail) / MIB);
    }
#if !defined(_WIN32)
    if (gethostname(out->host, sizeof out->host) != 0)
        out->host[0] = '\0';
    out->host[sizeof out->host - 1] = '\0';
#endif
    zcl_fleet_vitals_gpu_probe(out, NULL);
}

void zcl_fleet_vitals_measure_queue(struct zcl_fleet_vitals_now *out)
{
    int64_t running = 0, queued = 0;
    out->jobs_running = out->jobs_queued = -1;
    if (zcl_native_ops_host_queue_depth(&running, &queued)) {
        out->jobs_running = running;
        out->jobs_queued = queued;
    }
}

static bool vitals_push(struct json_value *obj, const char *key, int64_t value)
{
    if (value >= 0)
        return json_push_kv_int(obj, key, value);
    struct json_value null = {0};
    json_set_null(&null);
    bool ok = json_push_kv(obj, key, &null);
    json_free(&null);
    return ok;
}

/* A string fact this box cannot give is null, never "" or a guess. */
static bool vitals_push_str(struct json_value *obj, const char *key, const char *value)
{
    if (value && value[0])
        return json_push_kv_str(obj, key, value);
    struct json_value null = {0};
    json_set_null(&null);
    bool ok = json_push_kv(obj, key, &null);
    json_free(&null);
    return ok;
}

/* The host identity facts: name, canonical arch, CPU count and load. */
static bool vitals_push_host(struct json_value *data, const struct zcl_fleet_vitals_now *now,
                             const char *arch)
{
    return json_push_kv_str(data, "host", now->host) &&
           vitals_push_str(data, "arch", arch) &&
           vitals_push(data, "cpus", now->cpus) &&
           vitals_push(data, "load1_centi", now->load1_centi) &&
           vitals_push(data, "load5_centi", now->load5_centi) &&
           vitals_push(data, "load15_centi", now->load15_centi);
}

enum vitals_cpu_tick {
    VITALS_CPU_USER, VITALS_CPU_NICE, VITALS_CPU_SYSTEM, VITALS_CPU_IDLE,
    VITALS_CPU_IOWAIT, VITALS_CPU_IRQ, VITALS_CPU_SOFTIRQ, VITALS_CPU_STEAL,
    VITALS_CPU_TICK_COUNT,
};

/* Both arrays contain the first eight /proc/stat CPU counters in order. */
int64_t zcl_fleet_vitals_cpu_delta(const uint64_t *before, const uint64_t *after);
int64_t zcl_fleet_vitals_cpu_delta(const uint64_t *before, const uint64_t *after)
{
    uint64_t total = 0, busy = 0;
    for (unsigned i = 0; i < VITALS_CPU_TICK_COUNT; ++i) {
        if (after[i] < before[i])
            return -1;
        uint64_t delta = after[i] - before[i];
        if (delta > UINT64_MAX - total)
            return -1;
        total += delta;
        if (i != VITALS_CPU_IDLE && i != VITALS_CPU_IOWAIT && i != VITALS_CPU_STEAL)
            busy += delta;
    }
    if (total == 0)
        return -1;
    return (int64_t)(100.0L * ((long double)busy / (long double)total) + 0.5L);
}

#if defined(__linux__)
static bool vitals_read_cpu_ticks(uint64_t ticks[VITALS_CPU_TICK_COUNT])
{
    FILE *file = fopen("/proc/stat", "r");
    if (!file)
        return false;
    char line[256];
    bool read_ok = fgets(line, sizeof line, file) != NULL;
    if (fclose(file) != 0 || !read_ok || strncmp(line, "cpu ", 4) != 0 ||
        !strchr(line, '\n'))
        return false;

    /* User and nice already include guest time. */
    const char *field = line + 4;
    errno = 0;
    for (unsigned i = 0; i < VITALS_CPU_TICK_COUNT; ++i) {
        while (*field == ' ')
            ++field;
        if (*field < '0' || *field > '9')
            return false;
        char *end;
        unsigned long long value = strtoull(field, &end, 10);
        if (errno == ERANGE || value > UINT64_MAX || (*end != ' ' && *end != '\n'))
            return false;
        ticks[i] = (uint64_t)value;
        field = end;
    }
    return true;
}
#endif

static int64_t vitals_cpu_busy_pct(int64_t *sample_age_ms)
{
    *sample_age_ms = -1;
#if defined(__linux__)
    uint64_t before[VITALS_CPU_TICK_COUNT], after[VITALS_CPU_TICK_COUNT];
    const struct timespec interval = { .tv_nsec = 25000000L };
    if (!vitals_read_cpu_ticks(before) || nanosleep(&interval, NULL) != 0)
        return -1;

    int64_t sampled_ns = clock_now_monotonic_ns();
    if (sampled_ns <= 0 || !vitals_read_cpu_ticks(after))
        return -1;
    int64_t pct = zcl_fleet_vitals_cpu_delta(before, after);
    if (pct < 0)
        return -1;
    int64_t now_ns = clock_now_monotonic_ns();
    if (now_ns < sampled_ns)
        return -1;
    *sample_age_ms = (now_ns - sampled_ns) / INT64_C(1000000);
    return pct;
#else
    return -1;
#endif
}

bool zcl_fleet_vitals_cpu_json(struct json_value *data, int64_t busy_pct, int64_t age_ms);
bool zcl_fleet_vitals_cpu_json(struct json_value *data, int64_t busy_pct, int64_t age_ms)
{
    int64_t idle_pct = busy_pct < 0 ? -1 : 100 - busy_pct;
    return vitals_push(data, "cpu_busy_pct", busy_pct) &&
           vitals_push(data, "cpu_idle_pct", idle_pct) &&
           vitals_push(data, "sample_age_ms", age_ms);
}

static bool vitals_gpu_json(struct json_value *data, const struct zcl_fleet_vitals_now *now)
{
    bool ok = json_push_kv_int(data, "gpu_count", now->gpu_count) &&
              json_push_kv_bool(data, "gpu_available", now->gpu_available) &&
              json_push_kv_str(data, "gpu_vendor", now->gpu_vendor);
    return ok && vitals_push(data, "gpu_vram_mb", now->gpu_vram_mb);
}

static bool vitals_status_json(struct json_value *data, const struct zcl_fleet_vitals_now *now)
{
    int64_t sample_age_ms;
    int64_t cpu_busy_pct = vitals_cpu_busy_pct(&sample_age_ms);
    return vitals_push(data, "uptime_s", now->uptime_s) &&
           vitals_push(data, "jobs_running", now->jobs_running) &&
           vitals_push(data, "jobs_queued", now->jobs_queued) &&
           zcl_fleet_vitals_cpu_json(data, cpu_busy_pct, sample_age_ms) &&
           vitals_gpu_json(data, now);
}

void zcl_native_handle_fleet_vitals_read(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    (void)request;
    if (!reply)
        return;
    zcl_command_reply_init(reply, "zcl.fleet_vitals_read.v1");
    struct zcl_fleet_vitals_now now;
    char arch[64];
    zcl_fleet_vitals_measure(&now);
    zcl_fleet_vitals_measure_queue(&now);
    zcl_fleet_vitals_arch(arch, sizeof arch);
    bool ok = json_push_kv_str(&reply->data, "schema", "zcl.fleet_vitals_read.v1") &&
              vitals_push_host(&reply->data, &now, arch) &&
              vitals_push(&reply->data, "mem_total_mib", now.mem_total_mib) &&
              vitals_push(&reply->data, "mem_avail_mib", now.mem_avail_mib) &&
              vitals_push(&reply->data, "mem_used_mib", now.mem_used_mib) &&
              vitals_push(&reply->data, "disk_total_mib", now.disk_total_mib) &&
              vitals_push(&reply->data, "disk_used_mib", now.disk_used_mib) &&
              vitals_push(&reply->data, "disk_free_mib", now.disk_free_mib) &&
              vitals_status_json(&reply->data, &now);
    if (!ok) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_FAILED, "VITALS_READ_ALLOC",
                               "read", false, false,
                               "the reading could not be built", "");
        return;
    }
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = ZCL_COMMAND_EXIT_OK;
}
