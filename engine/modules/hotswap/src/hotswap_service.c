/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: atomic, lease-pinned publication of pure service vtables. */

#include "hotswap/hotswap_service.h"

#include "hotswap_loader_internal.h"
#include "hotswap/hotswap_module.h"
#include "hotswap/hotswap_artifact_digest.h"
#include "hotswap/hotswap_elf_probe.h"
#include "hotswap/hotswap_sealed_image.h"

#include "base/log_macros.h"
#include "base/safe_alloc.h"
#include "platform/fd_path.h"
#include "platform/time_compat.h"
#include "base/hex.h"
#include "crypto/sha256.h"

#include <errno.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#ifndef _WIN32
#include <unistd.h>
#endif
#if ZCL_HOTSWAP_NATIVE_AVAILABLE
#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#endif

struct service_image {
    void *handle;
    int fd;
};

/* A lease pins just the selected publication. The registry lock protects
 * membership, refs and retirement together. No module code runs under it. */
struct service_slot {
    char service_id[96];
    const void *vtable;
    struct service_image image;
    size_t refs;
    bool retired;
    struct service_slot *dispose_next;
};

static struct service_slot *g_services[ZCL_HOTSWAP_SERVICE_MAX];
static size_t g_service_count;
static size_t g_retired_pinned;
static uint32_t g_service_generation;
static atomic_flag g_service_lock = ATOMIC_FLAG_INIT;

struct service_manifest_row {
    const char *service_id;
    const char *source;
    const char *headers;
    const char *contract_headers;
    const char *probe;
};

static const struct service_manifest_row k_service_manifest[] = {
#define HOTSWAP_SERVICE(id_, source_, headers_, contract_headers_, imports_, abi_, schema_, wire_, kat_, probe_) \
    { (id_), (source_), (headers_), (contract_headers_), (probe_) },
#include "../../../engine/composition/hotswap_services.def"
#undef HOTSWAP_SERVICE
};

struct shadow_owner_row {
    const char *owner;
    const char *service;
};

static bool token_list_contains(const char *list, const char *token);

static const struct shadow_owner_row k_shadow_owners[] = {
#define HOTSHADOW_OWNER(owner_, service_) { (owner_), (service_) },
#define HOTSHADOW_SERVICE_MEMBERS(service_, members_)
#include "../../../engine/composition/hotswap_shadow_owners.def"
#undef HOTSHADOW_SERVICE_MEMBERS
#undef HOTSHADOW_OWNER
};

static const struct shadow_owner_row k_shadow_members[] = {
#define HOTSHADOW_OWNER(owner_, service_)
#define HOTSHADOW_SERVICE_MEMBERS(service_, members_) { (service_), (members_) },
#include "../../../engine/composition/hotswap_shadow_owners.def"
#undef HOTSHADOW_SERVICE_MEMBERS
#undef HOTSHADOW_OWNER
};

const char *zcl_hotswap_shadow_service_for_owner(const char *path)
{
    if (!path) return NULL;
    for (size_t i = 0; i < sizeof(k_shadow_owners) /
                            sizeof(k_shadow_owners[0]); i++)
        if (strcmp(path, k_shadow_owners[i].owner) == 0)
            return k_shadow_owners[i].service;
    for (size_t i = 0; i < sizeof(k_shadow_members) /
                            sizeof(k_shadow_members[0]); i++)
        if (token_list_contains(k_shadow_members[i].service, path))
            return k_shadow_members[i].owner;
    return NULL;
}

const char *zcl_hotswap_shadow_members_for_service(const char *service)
{
    if (!service) return NULL;
    for (size_t i = 0; i < sizeof(k_shadow_members) /
                            sizeof(k_shadow_members[0]); i++)
        if (strcmp(service, k_shadow_members[i].owner) == 0)
            return k_shadow_members[i].service;
    return NULL;
}

bool zcl_hotswap_shadow_path_is_static_owner(const char *path)
{
    if (!path) return false;
    for (size_t i = 0; i < sizeof(k_shadow_owners) /
                            sizeof(k_shadow_owners[0]); i++)
        if (strcmp(path, k_shadow_owners[i].owner) == 0) return true;
    return false;
}

static bool token_list_contains(const char *list, const char *token)
{
    if (!list || !token || !token[0] || strcmp(list, "-") == 0) return false;
    size_t want = strlen(token);
    for (const char *at = list; *at;) {
        while (*at == ' ' || *at == '\t') at++;
        const char *end = at;
        while (*end && *end != ' ' && *end != '\t') end++;
        if ((size_t)(end - at) == want && memcmp(at, token, want) == 0)
            return true;
        at = end;
    }
    return false;
}

const char *zcl_hotswap_service_contract_source_for_path(const char *path)
{
    if (!path) return NULL;
    for (size_t i = 0; i < sizeof(k_service_manifest) /
                            sizeof(k_service_manifest[0]); i++)
        if (token_list_contains(k_service_manifest[i].contract_headers, path))
            return k_service_manifest[i].source;
    return NULL;
}

const char *zcl_hotswap_service_source_for_path(const char *path)
{
    if (!path) return NULL;
    for (size_t i = 0; i < sizeof(k_service_manifest) /
                            sizeof(k_service_manifest[0]); i++)
        if (strcmp(path, k_service_manifest[i].source) == 0 ||
            token_list_contains(k_service_manifest[i].headers, path))
            return k_service_manifest[i].source;
    return NULL;
}

const char *zcl_hotswap_service_probe_for_source(const char *source)
{
    if (!source) return NULL;
    for (size_t i = 0; i < sizeof(k_service_manifest) /
                            sizeof(k_service_manifest[0]); i++)
        if (strcmp(source, k_service_manifest[i].source) == 0)
            return k_service_manifest[i].probe;
    return NULL;
}

const char *zcl_hotswap_service_probe_for_id(const char *service_id)
{
    if (!service_id) return NULL;
    for (size_t i = 0; i < sizeof(k_service_manifest) /
                            sizeof(k_service_manifest[0]); i++)
        if (strcmp(service_id, k_service_manifest[i].service_id) == 0)
            return k_service_manifest[i].probe;
    return NULL;
}

static void service_lock(void)
{
#ifndef _WIN32
    unsigned spins = 0;
#endif
    while (atomic_flag_test_and_set_explicit(&g_service_lock,
                                             memory_order_acquire)) {
#ifndef _WIN32
        /* Readers also take this lock. Back off if its owner was preempted
         * instead of continuously invalidating the shared cache line. */
        if (++spins == 64) {
            const struct timespec pause = {.tv_nsec = 10000L};
            (void)nanosleep(&pause, NULL);
            spins = 0;
        }
#endif
    }
}

static void service_unlock(void)
{
    atomic_flag_clear_explicit(&g_service_lock, memory_order_release);
}

static void copy_text(char *out, size_t out_sz, const char *text)
{
    if (!out || !out_sz) return;
    (void)snprintf(out, out_sz, "%.*s", (int)(out_sz - 1), text ? text : "");
}

static bool reject(struct zcl_hotswap_service_report *report,
                   const char *stage, bool dev_restart, const char *detail)
{
    copy_text(report->stage, sizeof(report->stage), stage);
    copy_text(report->error, sizeof(report->error), detail);
    report->rolled_back = true;
    report->dev_restart = dev_restart;
    LOG_WARN("hotswap.service", "reject service=%s stage=%s: %s",
             report->service_id, report->stage, report->error);
    return false;
}

static bool equal_text(const char *a, const char *b)
{
    return a && b && a[0] && strncmp(a, b, 4096) == 0 &&
           strnlen(a, 4096) < 4096;
}

/* Only pointers move on insertion. A lease always holds the stable slot.
 * On a miss, position gives the insertion point in the sorted prefix. */
static struct service_slot *service_find_locked(const char *id, size_t *position)
{
    size_t lo = 0, hi = g_service_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int cmp = strcmp(g_services[mid]->service_id, id);
        if (!cmp) {
            if (position) *position = mid;
            return g_services[mid];
        }
        if (cmp < 0) lo = mid + 1;
        else hi = mid;
    }
    if (position) *position = lo;
    return NULL;
}

static void service_image_close(struct service_image image)
{
#ifdef ZCL_DEV_BUILD
#if defined(__linux__) && !defined(_WIN32)
    if (image.handle) (void)dlclose(image.handle);
#endif
#endif
#ifndef _WIN32
    if (image.fd >= 0) (void)close(image.fd);
#else
    (void)image;
#endif
}

static void service_dispose(struct service_slot *slot)
{
    if (!slot) return;
    service_image_close(slot->image);
    free(slot);
}

/* Return only unpinned slots for disposal outside the lock. */
static struct service_slot *service_retire_locked(struct service_slot *slot)
{
    if (!slot || !slot->refs) return slot;
    slot->retired = true;
    g_retired_pinned++;
    return NULL;
}

const void *zcl_hotswap_service_acquire(
    const char *service_id, struct zcl_hotswap_service_lease *lease)
{
    if (!lease) return NULL;
    lease->snapshot = NULL;
    if (!service_id || !service_id[0]) return NULL;
    service_lock();
    struct service_slot *slot = service_find_locked(service_id, NULL);
    if (slot && slot->refs < SIZE_MAX) {
        slot->refs++;
        lease->snapshot = slot;
    }
    service_unlock();
    return lease->snapshot ? slot->vtable : NULL;
}

void zcl_hotswap_service_release(struct zcl_hotswap_service_lease *lease)
{
    if (!lease || !lease->snapshot) return;
    struct service_slot *slot = lease->snapshot;
    lease->snapshot = NULL;
    service_lock();
    bool dispose = --slot->refs == 0 && slot->retired;
    if (dispose) g_retired_pinned--;
    service_unlock();
    if (dispose) service_dispose(slot);
}

uint32_t zcl_hotswap_service_generation(void)
{
    service_lock();
    uint32_t generation = g_service_generation;
    service_unlock();
    return generation;
}

bool zcl_hotswap_service_all_retired_quiesced(void)
{
    service_lock();
    bool quiet = g_retired_pinned == 0;
    service_unlock();
    return quiet;
}

void zcl_hotswap_service_reset(void)
{
    struct service_slot *retired = NULL;
    service_lock();
    for (size_t i = 0; i < g_service_count; i++) {
        struct service_slot *slot = service_retire_locked(g_services[i]);
        if (slot) {
            slot->dispose_next = retired;
            retired = slot;
        }
        g_services[i] = NULL;
    }
    g_service_count = 0;
    g_service_generation = 0;
    service_unlock();
    while (retired) {
        struct service_slot *next = retired->dispose_next;
        service_dispose(retired);
        retired = next;
    }
}

static bool service_fields_reject(
    const struct zcl_hotswap_service_contract *contract,
    const struct zcl_hotswap_service_candidate *candidate,
    struct zcl_hotswap_service_report *report)
{
    const char *field = !contract ? "contract" :
        !candidate ? "candidate" :
        !contract->service_id ? "contract.service_id" :
        !contract->source_tu ? "contract.source_tu" :
        !candidate->service_id ? "candidate.service_id" :
        !candidate->source_tu ? "candidate.source_tu" :
        !contract->frozen_kat ? "contract.frozen_kat" : "candidate.vtable";
    char detail[256];
    (void)snprintf(detail, sizeof(detail),
                   "The service update is missing %s; correct the field and reprobe (run the compatibility check again).", field);
    return reject(report, "fields", false, detail);
}

static bool service_identity_reject(
    const struct zcl_hotswap_service_contract *contract,
    const struct zcl_hotswap_service_candidate *candidate,
    struct zcl_hotswap_service_report *report)
{
    bool id = !equal_text(contract->service_id, candidate->service_id);
    char detail[256];
    (void)snprintf(detail, sizeof(detail),
                   "%s mismatch: got '%.80s', expected '%.80s'; "
                   "correct the field and reprobe",
                   id ? "service_id" : "source_tu",
                   id ? candidate->service_id : candidate->source_tu,
                   id ? contract->service_id : contract->source_tu);
    return reject(report, "service", false, detail);
}

static bool service_fields_missing(
    const struct zcl_hotswap_service_contract *contract,
    const struct zcl_hotswap_service_candidate *candidate)
{
    return !contract || !candidate || !contract->service_id ||
           !contract->source_tu || !candidate->service_id ||
           !candidate->source_tu || !contract->frozen_kat ||
           !candidate->vtable;
}

/* Reject (and report true) when the candidate drifted from the frozen
 * contract in ABI, schema, wire or KAT identity; all need DEV_RESTART. */
static bool service_contract_drift_reject(
    const struct zcl_hotswap_service_contract *contract,
    const struct zcl_hotswap_service_candidate *candidate,
    struct zcl_hotswap_service_report *report)
{
    if (!contract->vtable_size || !contract->abi_version ||
        contract->abi_version != candidate->abi_version ||
        contract->vtable_size != candidate->vtable_size ||
        !equal_text(contract->abi_fingerprint,
                    candidate->abi_fingerprint)) {
        (void)reject(report, "abi", true,
                     "service ABI changed; select DEV_RESTART");
        return true;
    }
    if (!equal_text(contract->schema_fingerprint,
                    candidate->schema_fingerprint)) {
        (void)reject(report, "schema", true,
                     "service schema changed; select DEV_RESTART");
        return true;
    }
    if (!equal_text(contract->wire_fingerprint,
                    candidate->wire_fingerprint)) {
        (void)reject(report, "wire", true,
                     "service wire contract changed; select DEV_RESTART");
        return true;
    }
    if (!equal_text(contract->kat_fingerprint,
                    candidate->kat_fingerprint)) {
        (void)reject(report, "kat", true,
                     "frozen KAT identity changed; select DEV_RESTART");
        return true;
    }
    return false;
}

static bool service_activate(
    const struct zcl_hotswap_service_contract *contract,
    const struct zcl_hotswap_service_candidate *candidate,
    struct service_image image, struct zcl_hotswap_service_report *report)
{
    struct service_slot *next = zcl_calloc(1, sizeof(*next), "service slot");
    if (!next)
        return reject(report, "publish", false, "service slot allocation failed");
    copy_text(next->service_id, sizeof(next->service_id), contract->service_id);
    next->vtable = candidate->vtable;
    next->image = image;
    service_lock();
    size_t i;
    struct service_slot *old = service_find_locked(next->service_id, &i);
    if ((!old && g_service_count == ZCL_HOTSWAP_SERVICE_MAX) ||
        g_service_generation == UINT32_MAX) {
        service_unlock();
        free(next); /* image ownership transfers only on success */
        return reject(report, "capacity", false, "service registry capacity exceeded");
    }
    if (old) {
        old = service_retire_locked(old);
    } else {
        memmove(g_services + i + 1, g_services + i,
                (g_service_count - i) * sizeof(*g_services));
        g_service_count++;
    }
    g_services[i] = next;
    report->generation = ++g_service_generation;
    service_unlock();
    service_dispose(old);
    report->ok = true;
    report->activated = true;
    copy_text(report->stage, sizeof(report->stage), "activated");
    return true;
}

static bool service_publish_image(
    struct service_image image,
    const struct zcl_hotswap_service_contract *contract,
    const struct zcl_hotswap_service_candidate *candidate,
    bool activate, struct zcl_hotswap_service_report *report)
{
    if (!report)
        LOG_FAIL("hotswap.service", "publish report is NULL");
    memset(report, 0, sizeof(*report));
    report->verify_only = !activate;
    if (contract) copy_text(report->service_id, sizeof(report->service_id),
                            contract->service_id);
#ifdef _WIN32
    if (activate)
        return reject(report, "windows", false,
                      "service activation is disabled on Windows pending "
                      "validated PE imports and immutable staging");
#endif
    if (service_fields_missing(contract, candidate))
        return service_fields_reject(contract, candidate, report);
    if (!contract->service_id[0] ||
        strnlen(contract->service_id, sizeof(report->service_id)) == sizeof(report->service_id))
        return reject(report, "fields", false, "invalid contract.service_id");
    if (!equal_text(contract->service_id, candidate->service_id) ||
        !equal_text(contract->source_tu, candidate->source_tu))
        return service_identity_reject(contract, candidate, report);
    if (service_contract_drift_reject(contract, candidate, report))
        return false;
    char why[192] = {0};
    int64_t execute_started = platform_time_monotonic_us();
    bool kat_ok = contract->frozen_kat(candidate->vtable, why, sizeof(why));
    why[sizeof(why) - 1] = '\0';
    report->execute_us = platform_time_monotonic_us() - execute_started;
    if (!kat_ok)
        return reject(report, "kat", false,
                      why[0] ? why : "frozen KAT failed");
    report->probed = true;
    if (!activate) {
        report->ok = true;
        copy_text(report->stage, sizeof(report->stage), "verified");
        return true;
    }

    return service_activate(contract, candidate, image, report);
}

bool zcl_hotswap_service_publish(
    const struct zcl_hotswap_service_contract *contract,
    const struct zcl_hotswap_service_candidate *candidate,
    bool activate, struct zcl_hotswap_service_report *report)
{
    return service_publish_image((struct service_image){.fd = -1}, contract,
                                 candidate, activate, report);
}

#if defined(ZCL_TESTING) && !defined(_WIN32)
/* A descriptor-only image follows the same ownership transfer as a module. */
bool hotswap_test_publish_fd(int fd,
    const struct zcl_hotswap_service_contract *contract,
    const struct zcl_hotswap_service_candidate *candidate,
    struct zcl_hotswap_service_report *report)
{
    return service_publish_image((struct service_image){.fd = fd}, contract,
                                 candidate, true, report);
}
#endif

/* Host exclusions nest INSIDE the plain `#ifdef ZCL_DEV_BUILD` region so a
 * dl* call site can never leave the dev-only region (check-hotswap-dev-only
 * reads that exact toggle; a release build must link zero dl* code). */
#ifdef ZCL_DEV_BUILD
#if defined(__linux__) && !defined(_WIN32)
static bool service_image_sha256(int fd, char digest_hex[65])
{
    if (lseek(fd, 0, SEEK_SET) < 0) return false;
    struct sha256_ctx ctx;
    sha256_init(&ctx);
    unsigned char bytes[64 * 1024];
    for (;;) {
        ssize_t count = read(fd, bytes, sizeof(bytes));
        if (count > 0) { sha256_write(&ctx, bytes, (size_t)count); continue; }
        if (count == 0) break;
        if (errno != EINTR) return false;
    }
    if (lseek(fd, 0, SEEK_SET) < 0) return false;
    unsigned char digest[SHA256_OUTPUT_SIZE];
    sha256_finalize(&ctx, digest);
    zcl_hex_encode(digest, sizeof(digest), digest_hex);
    return true;
}

static bool service_image_shape_ok(int fd, char *why, size_t why_sz)
{
    struct hotswap_elf_facts facts;
    if (!hotswap_elf_probe_fd(fd, &facts, why, why_sz)) return false;
    if (facts.has_dt_init || facts.init_array_entries ||
        facts.preinit_array_entries || facts.ifunc_symbol_count ||
        facts.has_irelative_relocation) {
        copy_text(why, why_sz, "service image has pre-load executable code");
        return false;
    }
    if (facts.has_runpath || facts.needed_truncated) {
        copy_text(why, why_sz, "service image has unbounded dependencies");
        return false;
    }
    for (size_t i = 0; i < facts.needed_count; i++)
        if (strcmp(facts.needed[i], "libc.so.6") != 0 &&
            strcmp(facts.needed[i], "libm.so.6") != 0) {
            copy_text(why, why_sz, "service image has an unapproved dependency");
            return false;
        }
    return true;
}

static int service_sealed_image(const char *path, char sha256[65],
                                char sha3[65],
                                char *why, size_t why_sz)
{
    int source = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    struct stat st;
    if (source < 0 || fstat(source, &st) != 0 || !S_ISREG(st.st_mode)) {
        if (source >= 0) (void)close(source);
        copy_text(why, why_sz, "cannot pin a regular service artifact");
        return -1;
    }
    int image = hotswap_sealed_image_from_fd(source, why, why_sz);
    (void)close(source);
    if (image < 0) return -1;
    if (!service_image_shape_ok(image, why, why_sz) ||
        !service_image_sha256(image, sha256) ||
        !hotswap_artifact_sha3_fd(image, sha3)) {
        if (!why[0]) copy_text(why, why_sz, "cannot hash sealed service image");
        (void)close(image);
        return -1;
    }
    return image;
}

static void *service_open_image(const char *path, char sha256[65],
                                char sha3[65],
                                int64_t *load_us, int *image_fd,
                                struct zcl_hotswap_service_report *report)
{
    char why[256] = {0};
    int image = service_sealed_image(path, sha256, sha3, why, sizeof(why));
    if (image < 0) {
        (void)reject(report, "image", false, why);
        return NULL;
    }
    char pinned[64];
    if (!platform_fd_path(pinned, sizeof(pinned), image, NULL)) {
        (void)close(image);
        (void)reject(report, "image", false,
                     "cannot name sealed service image");
        return NULL;
    }
    int64_t started = platform_time_monotonic_us();
    void *handle = dlopen(pinned, RTLD_NOW | RTLD_LOCAL);
    *load_us = platform_time_monotonic_us() - started;
    if (!handle) {
        (void)reject(report, "dlopen", false, dlerror());
        (void)close(image);
    } else {
        /* Keep /proc/self/fd/N unique while dlopen caches that name. */
        *image_fd = image;
    }
    return handle;
}

static const struct zcl_hotswap_service_contract *service_contract_for(
    const struct zcl_hotswap_service_contract *const *contracts,
    size_t contract_count,
    const struct zcl_hotswap_service_candidate *candidate)
{
    const struct zcl_hotswap_service_contract *match = NULL;
    for (size_t i = 0; i < contract_count; i++)
        if (contracts && contracts[i] &&
            equal_text(contracts[i]->service_id, candidate->service_id)) {
            if (match) return NULL;
            match = contracts[i];
        }
    return match;
}

bool zcl_hotswap_service_activate_so_any(
    const char *so_path, const char *resolved_datadir, bool request_activate,
    const struct zcl_hotswap_service_contract *const *contracts,
    size_t contract_count,
    struct zcl_hotswap_service_report *report)
{
    if (!report)
        LOG_FAIL("hotswap.service", "activation report is NULL");
    memset(report, 0, sizeof(*report));
    report->verify_only = !request_activate;
    char why[256] = {0};
    if (!hotswap_path_is_acceptable(so_path, why, sizeof(why)))
        return reject(report, "path", false, why);
    if (request_activate &&
        !hotswap_activation_authorized(resolved_datadir, why, sizeof(why)))
        return reject(report, "authorize", false, why);
    int64_t load_us = 0;
    char sha256[65] = {0}, sha3[65] = {0};
    struct service_image image = {0};
    void *handle = service_open_image(so_path, sha256, sha3, &load_us,
                                      &image.fd, report);
    image.handle = handle;
    if (!handle) return false;
    copy_text(report->loaded_image_sha256,
              sizeof(report->loaded_image_sha256), sha256);
    copy_text(report->loaded_image_sha3_256,
              sizeof(report->loaded_image_sha3_256), sha3);
    dlerror();
    const struct zcl_hotswap_service_candidate *candidate =
        dlsym(handle, ZCL_HOTSWAP_SERVICE_SYMBOL);
    const char *sym_error = dlerror();
    if (sym_error || !candidate) {
        service_image_close(image);
        return reject(report, "symbol", false,
                      "artifact does not export a service descriptor");
    }
    report->recognized = true;
    const struct zcl_hotswap_service_contract *contract =
        service_contract_for(contracts, contract_count, candidate);
    if (!contract) {
        copy_text(report->service_id, sizeof(report->service_id),
                  candidate->service_id);
        service_image_close(image);
        return reject(report, "service", true,
                      "service id has no unique resident frozen contract; select DEV_RESTART");
    }
    bool published = service_publish_image(image,
        contract, candidate, request_activate, report);
    copy_text(report->loaded_image_sha256,
              sizeof(report->loaded_image_sha256), sha256);
    copy_text(report->loaded_image_sha3_256,
              sizeof(report->loaded_image_sha3_256), sha3);
    report->load_us = load_us;
    report->recognized = true;
    if (!published || !request_activate)
        service_image_close(image);
    return published;
}

bool zcl_hotswap_service_activate_so(
    const char *so_path, const char *resolved_datadir, bool request_activate,
    const struct zcl_hotswap_service_contract *contract,
    struct zcl_hotswap_service_report *report)
{
    const struct zcl_hotswap_service_contract *contracts[] = {contract};
    return zcl_hotswap_service_activate_so_any(
        so_path, resolved_datadir, request_activate, contracts, 1, report);
}

/* Verify-only probe of an already-open, already-confined image descriptor.
 * The mapping is the kernel's /proc/self/fd link for exactly that inode; no
 * pathname is resolved. `loaded` runs after the descriptor is resolved and
 * the resident contract selected, before any candidate function executes. */
bool zcl_hotswap_service_probe_fd_any(
    int image_fd,
    const struct zcl_hotswap_service_contract *const *contracts,
    size_t contract_count, zcl_hotswap_service_loaded_fn loaded,
    void *loaded_ctx, struct zcl_hotswap_service_report *report)
{
    if (!report)
        LOG_FAIL("hotswap.service", "probe report is NULL");
    memset(report, 0, sizeof(*report));
    report->verify_only = true;
    char pinned[PATH_MAX];
    if (image_fd < 0 || !platform_fd_path(pinned, sizeof(pinned), image_fd,
                                          NULL))
        return reject(report, "path", false, "image descriptor unavailable");
    void *handle = dlopen(pinned, RTLD_NOW | RTLD_LOCAL);
    if (!handle)
        return reject(report, "dlopen", false, dlerror());
    dlerror();
    const struct zcl_hotswap_service_candidate *candidate =
        dlsym(handle, ZCL_HOTSWAP_SERVICE_SYMBOL);
    const char *sym_error = dlerror();
    if (sym_error || !candidate) {
        (void)dlclose(handle);
        return reject(report, "symbol", false,
                      "artifact does not export a service descriptor");
    }
    report->recognized = true;
    const struct zcl_hotswap_service_contract *contract =
        service_contract_for(contracts, contract_count, candidate);
    copy_text(report->service_id, sizeof(report->service_id),
              candidate->service_id);
    char why[192] = {0};
    bool ok = false;
    if (!contract)
        ok = reject(report, "service", true,
                    "service id has no unique resident frozen contract; select DEV_RESTART");
    else if (loaded && !loaded(loaded_ctx, why, sizeof(why)))
        ok = reject(report, "confine", false,
                    why[0] ? why : "post-load confinement failed");
    else
        ok = zcl_hotswap_service_publish(contract, candidate, false, report);
    report->recognized = true;
    (void)dlclose(handle);
    return ok;
}
#else
#define ZCL_HOTSWAP_SERVICE_UNAVAILABLE 1
#endif /* Linux */
#else
#define ZCL_HOTSWAP_SERVICE_UNAVAILABLE 1
#endif /* ZCL_DEV_BUILD */

#ifdef ZCL_HOTSWAP_SERVICE_UNAVAILABLE
bool zcl_hotswap_service_activate_so_any(
    const char *so_path, const char *resolved_datadir, bool request_activate,
    const struct zcl_hotswap_service_contract *const *contracts,
    size_t contract_count,
    struct zcl_hotswap_service_report *report)
{
    (void)so_path; (void)resolved_datadir; (void)request_activate;
    (void)contracts; (void)contract_count;
    if (!report)
        LOG_FAIL("hotswap.service", "activation report is NULL");
    memset(report, 0, sizeof(*report));
    return reject(report, hotswap_native_unavailable_stage(), false,
                  hotswap_native_unavailable_reason());
}

bool zcl_hotswap_service_activate_so(
    const char *so_path, const char *resolved_datadir, bool request_activate,
    const struct zcl_hotswap_service_contract *contract,
    struct zcl_hotswap_service_report *report)
{
    const struct zcl_hotswap_service_contract *contracts[] = {contract};
    return zcl_hotswap_service_activate_so_any(
        so_path, resolved_datadir, request_activate, contracts, 1, report);
}

bool zcl_hotswap_service_probe_fd_any(
    int image_fd,
    const struct zcl_hotswap_service_contract *const *contracts,
    size_t contract_count, zcl_hotswap_service_loaded_fn loaded,
    void *loaded_ctx, struct zcl_hotswap_service_report *report)
{
    (void)image_fd; (void)contracts; (void)contract_count;
    (void)loaded; (void)loaded_ctx;
    if (!report)
        LOG_FAIL("hotswap.service", "probe report is NULL");
    memset(report, 0, sizeof(*report));
    return reject(report, hotswap_native_unavailable_stage(), false,
                  hotswap_native_unavailable_reason());
}
#endif /* ZCL_HOTSWAP_SERVICE_UNAVAILABLE */
#undef ZCL_HOTSWAP_SERVICE_UNAVAILABLE
