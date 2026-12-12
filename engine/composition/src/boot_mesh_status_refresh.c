/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Bounded, sync-subordinate refresh of paired-machine status. */

#include "config/boot_mesh_status.h"
#include "config/boot_mesh_status_compute.h"
#include "boot_mesh_status_internal.h"

#include "config/boot_internal.h"
#include "config/db_service.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "json/json.h"
#include "models/database.h"
#include "models/mesh_machine_observation.h"
#include "models/mesh_pairing.h"
#include "services/disk_monitor.h"
#include "services/subordinate_work_admission.h"
#include "supervisors/domains.h"
#include "sync/sync_state.h"
#include "util/log_macros.h"
#include "util/mem_pressure.h"
#include "util/supervisor.h"
#include "util/sync.h"
#include "util/thread_registry.h"
#include "platform/clock.h"
#include "platform/time_compat.h"

#include <limits.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#define MESH_REFRESH_INFLIGHT_MAX 2u
#define MESH_REFRESH_OK_INTERVAL_S 15
#define MESH_REFRESH_BACKOFF_S 30

static_assert(MESH_REFRESH_INFLIGHT_MAX <= MESH_STATUS_PENDING_MAX);

struct mesh_refresh_slot {
    bool used;
    char pairing_id[MESH_PAIRING_ID_HEX + 1];
    uint8_t request_id[32];
};

struct mesh_refresh_write {
    struct db_mesh_machine_observation row;
};

static zcl_mutex_t g_refresh_lock;
static _Atomic int g_refresh_lock_state;
static struct boot_svc_ctx *g_refresh_svc;
static struct liveness_contract g_refresh_contract;
static supervisor_child_id g_refresh_child = SUPERVISOR_INVALID_ID;
static struct mesh_refresh_slot g_refresh_slots[MESH_REFRESH_INFLIGHT_MAX];
static struct mesh_refresh_cooldown
    g_refresh_cooldowns[MESH_REFRESH_PAIRING_MAX];
static int64_t g_refresh_last_admit;
static uint64_t g_refresh_completed;

/* Protected by g_refresh_lock. Pending stays set while the probe runs.
 * Join ownership stays with thread_registry (NULL out_tid) so a stalled
 * compiler filesystem never blocks node shutdown indefinitely. */
static zcl_cond_t g_toolchain_cond;
static bool g_toolchain_active;
static bool g_toolchain_pending;
static bool g_toolchain_stopping;

enum refresh_phase { REFRESH_IDLE, REFRESH_PLUGIN_CACHE, REFRESH_LOCK,
    REFRESH_POLL, REFRESH_RESOURCES, REFRESH_PAIRING_LIST, REFRESH_BEGIN };
static _Atomic int g_refresh_phase;
static const char *const g_refresh_phase_names[] = {
    "idle", "plugin_cache", "lock", "poll", "resources", "pairing_list", "begin"
};
#ifdef ZCL_TESTING
static void (*g_refresh_phase_hook)(const char *);
void boot_mesh_status_refresh_test_set_phase_hook(void (*hook)(const char *))
{
    g_refresh_phase_hook = hook;
}
#endif
static void refresh_phase_set(enum refresh_phase phase)
{
    atomic_store_explicit(&g_refresh_phase, phase, memory_order_relaxed);
#ifdef ZCL_TESTING
    if (g_refresh_phase_hook) g_refresh_phase_hook(g_refresh_phase_names[phase]);
#endif
}
bool boot_mesh_status_refresh_dump_state_json(struct json_value *out, const char *key)
{
    (void)key;
    if (!out) return false;
    int phase = atomic_load_explicit(&g_refresh_phase, memory_order_relaxed);
    json_set_object(out);
    return json_push_kv_str(out, "phase", g_refresh_phase_names[phase]);
}

static void refresh_lock(void)
{
    if (atomic_load_explicit(&g_refresh_lock_state, memory_order_acquire) != 2) {
        int expected = 0;
        if (atomic_compare_exchange_strong_explicit(
                &g_refresh_lock_state, &expected, 1, memory_order_acq_rel,
                memory_order_acquire)) {
            zcl_mutex_init(&g_refresh_lock);
            zcl_cond_init(&g_toolchain_cond);
            atomic_store_explicit(&g_refresh_lock_state, 2,
                                  memory_order_release);
        } else {
            while (atomic_load_explicit(&g_refresh_lock_state,
                                        memory_order_acquire) != 2)
                ;
        }
    }
    zcl_mutex_lock(&g_refresh_lock);
}

static void *refresh_toolchain_worker(void *arg)
{
    (void)arg;
    refresh_lock();
    while (!g_toolchain_stopping && !thread_registry_shutdown_requested()) {
        if (!g_toolchain_pending) {
            zcl_cond_wait(&g_toolchain_cond, &g_refresh_lock);
            continue;
        }
        zcl_mutex_unlock(&g_refresh_lock);
        (void)mesh_status_compute_refresh_toolchain();
        refresh_lock();
        g_toolchain_pending = false;
    }
    g_toolchain_active = false;
    zcl_cond_broadcast(&g_toolchain_cond);
    zcl_mutex_unlock(&g_refresh_lock);
    return NULL;
}

static void refresh_ensure_toolchain_worker_locked(void)
{
    if (g_toolchain_active || g_toolchain_stopping)
        return;
    g_toolchain_pending = false;
    g_toolchain_active = true;
    int rc = thread_registry_spawn("mesh-toolchain-probe", // thread-supervision-ok:one bounded probe at a time, registry-owned bounded join at shutdown
                                   refresh_toolchain_worker, NULL,
                                   NULL);
    if (rc != 0) {
        g_toolchain_active = false;
        LOG_ERROR("net.mesh_status", "Could not start the compiler probe worker (error %d)", rc);
    }
}

static void refresh_schedule_toolchain(void)
{
    refresh_ensure_toolchain_worker_locked();
    if (g_toolchain_active && !g_toolchain_pending) {
        g_toolchain_pending = true;
        zcl_cond_signal(&g_toolchain_cond);
    }
}

static bool refresh_row_from_receipt(
    const struct mesh_status_receipt_v1 *receipt,
    struct db_mesh_machine_observation *row)
{
    if (!receipt || !row || receipt->observed_unix > INT64_MAX ||
        receipt->expires_unix > INT64_MAX)
        return false;
    memset(row, 0, sizeof(*row));
    zcl_hex_encode(receipt->pairing_id, 32, row->pairing_id);
    if (mesh_status_receipt_v1_encode(
            receipt, row->receipt_wire, sizeof(row->receipt_wire),
            &row->receipt_len) != MESH_STATUS_PROTO_OK ||
        mesh_status_receipt_v1_root(receipt, row->receipt_root) !=
            MESH_STATUS_PROTO_OK)
        return false;
    row->status = receipt->status;
    row->observed_unix = (int64_t)receipt->observed_unix;
    row->expires_unix = (int64_t)receipt->expires_unix;
    row->received_unix = (int64_t)platform_time_wall_time_t();
    return row->received_unix > 0;
}

static bool refresh_write_run(struct node_db *ndb, void *opaque)
{
    struct mesh_refresh_write *write = opaque;
    return ndb && write &&
           db_mesh_machine_observation_save(ndb, &write->row);
}

bool boot_mesh_status_receipt_persist(
    struct db_service *dbsvc,
    const struct mesh_status_receipt_v1 *receipt)
{
    struct mesh_refresh_write write;
    if (!dbsvc || !refresh_row_from_receipt(receipt, &write.row))
        return false;
    return db_service_run_write(dbsvc, refresh_write_run, &write);
}

static void refresh_write_free(void *opaque)
{
    free(opaque);
}

static bool refresh_enqueue_receipt(struct db_service *dbsvc,
                                    const struct mesh_status_receipt_v1 *receipt)
{
    struct mesh_refresh_write *write =
        zcl_calloc(1, sizeof(*write), "mesh_status.refresh_write");
    if (!write)
        return false;
    if (!refresh_row_from_receipt(receipt, &write->row)) {
        free(write);
        return false;
    }
    return db_service_enqueue_write(dbsvc, refresh_write_run, write,
                                    refresh_write_free);
}

/* A departed pairing must not occupy a slot for the service lifetime.
 * Preserve the retry deadlines of every pairing still in this batch. */
void mesh_refresh_prune(struct mesh_refresh_cooldown *entries, size_t capacity,
                        const struct db_mesh_pairing *rows, int count)
{
    for (size_t i = 0; i < capacity; i++) {
        if (!entries[i].used)
            continue;
        int j = 0;
        while (j < count && strcmp(entries[i].pairing_id, rows[j].pairing_id) != 0)
            j++;
        if (j == count)
            entries[i] = (struct mesh_refresh_cooldown){0};
    }
}

/* Only selection can allocate. A late completion must not recreate a
 * departed pairing after its cooldown has been pruned. */
static struct mesh_refresh_cooldown *refresh_cooldown(const char *pairing_id,
                                                       bool create)
{
    struct mesh_refresh_cooldown *free_slot = NULL;
    for (size_t i = 0; i < MESH_REFRESH_PAIRING_MAX; i++) {
        struct mesh_refresh_cooldown *entry = &g_refresh_cooldowns[i];
        if (entry->used && strcmp(entry->pairing_id, pairing_id) == 0)
            return entry;
        if (!entry->used && !free_slot)
            free_slot = entry;
    }
    if (!create)
        return NULL;
    if (free_slot) {
        free_slot->used = true;
        memcpy(free_slot->pairing_id, pairing_id, MESH_PAIRING_ID_HEX + 1u);
    }
    return free_slot;
}

static bool refresh_inflight(const char *pairing_id)
{
    for (size_t i = 0; i < MESH_REFRESH_INFLIGHT_MAX; i++)
        if (g_refresh_slots[i].used &&
            strcmp(g_refresh_slots[i].pairing_id, pairing_id) == 0)
            return true;
    return false;
}

static bool refresh_resources_allow(struct boot_svc_ctx *svc)
{
    if (!svc)
        return false;
    struct node_db *ndb = boot_node_db(svc);
    struct db_service *dbsvc = boot_db_service(svc);
    if (!ndb || !dbsvc)
        return false;
    struct subordinate_work_facts facts;
    struct zcl_result observation = subordinate_work_admission_observe(
        boot_running(svc), db_service_is_started(dbsvc), ndb, &facts);
    return observation.ok &&
           subordinate_work_admission_decide(&facts) ==
               SUBORDINATE_WORK_ADMIT;
}

#ifdef ZCL_TESTING
bool boot_mesh_status_refresh_test_gate(
    bool running, int sync_state, int disk_level, int memory_level,
    bool long_db_operation, bool db_service_started,
    const struct node_db_status *db_status)
{
    struct subordinate_work_facts facts = {
        .running = running,
        .sync_at_tip = sync_state == SYNC_AT_TIP,
        .disk_clear = disk_level == DISK_MONITOR_OK,
        .memory_clear = memory_level < MEM_HIGH,
        .db_long_operation_clear = !long_db_operation,
        .persistence_ready = db_service_started,
        .db_open = db_status && db_status->open,
        .db_transaction_clear = db_status && !db_status->tx_open,
        .db_turbo_clear = db_status && !db_status->turbo_mode,
        .db_pending_blocks_clear =
            db_status && db_status->sync_pending_blocks == 0,
    };
    return subordinate_work_admission_decide(&facts) ==
           SUBORDINATE_WORK_ADMIT;
}
#endif

static void refresh_poll(struct boot_svc_ctx *svc, int64_t now)
{
    for (size_t i = 0; i < MESH_REFRESH_INFLIGHT_MAX; i++) {
        struct mesh_refresh_slot *slot = &g_refresh_slots[i];
        if (!slot->used)
            continue;
        struct mesh_status_receipt_v1 receipt;
        enum boot_mesh_status_poll_state state =
            boot_mesh_status_poll(slot->request_id, &receipt);
        if (state == MESH_STATUS_POLL_PENDING)
            continue;
        struct mesh_refresh_cooldown *cooldown =
            refresh_cooldown(slot->pairing_id, false);
        if ((state == MESH_STATUS_POLL_OK ||
             state == MESH_STATUS_POLL_REFUSED) &&
            refresh_enqueue_receipt(boot_db_service(svc), &receipt)) {
            if (cooldown)
                cooldown->next_attempt = now + MESH_REFRESH_OK_INTERVAL_S;
            memset(slot, 0, sizeof(*slot));
            g_refresh_completed++;
            supervisor_progress(g_refresh_child,
                                (int64_t)g_refresh_completed);
        } else if (state == MESH_STATUS_POLL_EXPIRED ||
                   state == MESH_STATUS_POLL_UNKNOWN) {
            if (cooldown)
                cooldown->next_attempt = now + MESH_REFRESH_BACKOFF_S;
            memset(slot, 0, sizeof(*slot));
        }
    }
}

static struct mesh_refresh_slot *refresh_find_free_slot(void)
{
    for (size_t i = 0; i < MESH_REFRESH_INFLIGHT_MAX; i++)
        if (!g_refresh_slots[i].used)
            return &g_refresh_slots[i];
    return NULL;
}

static struct db_mesh_pairing *refresh_select_pairing(
    struct db_mesh_pairing *rows, int count, int64_t now,
    struct mesh_refresh_cooldown **cooldown_out)
{
    struct db_mesh_pairing *choice = NULL;
    struct mesh_refresh_cooldown *chosen = NULL;
    mesh_refresh_prune(g_refresh_cooldowns, MESH_REFRESH_PAIRING_MAX, rows, count);
    for (int i = 0; i < count; i++) {
        if (!mesh_pairing_allows(&rows[i], MESH_PAIRING_CAP_STATUS_READ, now) ||
            refresh_inflight(rows[i].pairing_id))
            continue;
        struct mesh_refresh_cooldown *cooldown =
            refresh_cooldown(rows[i].pairing_id, true);
        if (!cooldown || cooldown->next_attempt > now)
            continue;
        if (!choice || cooldown->next_attempt < chosen->next_attempt) {
            choice = &rows[i];
            chosen = cooldown;
        }
    }
    *cooldown_out = chosen;
    return choice;
}

#ifdef ZCL_TESTING
/* Supply the pairing list and send outcome without a live service. */
int mesh_refresh_test_select(struct db_mesh_pairing *rows, int count, int64_t now,
                             const uint8_t request_id[32], int64_t deadline)
{
    refresh_lock();
    struct mesh_refresh_cooldown *cooldown = NULL;
    struct mesh_refresh_slot *slot = refresh_find_free_slot();
    struct db_mesh_pairing *row = !g_refresh_svc && slot
        ? refresh_select_pairing(rows, count, now, &cooldown) : NULL;
    if (row) {
        cooldown->next_attempt = deadline;
        if (request_id) {
            slot->used = true;
            memcpy(slot->request_id, request_id, 32);
            memcpy(slot->pairing_id, row->pairing_id, sizeof(slot->pairing_id));
        }
    }
    zcl_mutex_unlock(&g_refresh_lock);
    return row ? (int)(row - rows) : -1;
}

bool mesh_refresh_test_poll(int64_t now, struct mesh_refresh_cooldown *snapshot)
{
    refresh_lock();
    if (g_refresh_svc) {
        zcl_mutex_unlock(&g_refresh_lock);
        return false;
    }
    refresh_poll(NULL, now);
    memcpy(snapshot, g_refresh_cooldowns, sizeof(g_refresh_cooldowns));
    bool cleared = !g_refresh_slots[0].used;
    memset(g_refresh_slots, 0, sizeof(g_refresh_slots));
    memset(g_refresh_cooldowns, 0, sizeof(g_refresh_cooldowns));
    zcl_mutex_unlock(&g_refresh_lock);
    return cleared;
}
#endif

static void refresh_begin_one(struct boot_svc_ctx *svc, int64_t now)
{
    if (now <= g_refresh_last_admit)
        return;
    struct mesh_refresh_slot *slot = refresh_find_free_slot();
    if (!slot)
        return;
    struct db_mesh_pairing rows[MESH_REFRESH_PAIRING_MAX];
    refresh_phase_set(REFRESH_PAIRING_LIST);
    int count = db_mesh_pairing_list(boot_node_db(svc), rows,
                                     MESH_REFRESH_PAIRING_MAX);
    if (count <= 0)
        return;
    struct mesh_refresh_cooldown *choice_cooldown = NULL;
    struct db_mesh_pairing *choice =
        refresh_select_pairing(rows, count, now, &choice_cooldown);
    if (!choice)
        return;
    g_refresh_last_admit = now;
    refresh_phase_set(REFRESH_BEGIN);
    enum boot_mesh_status_begin_result began =
        boot_mesh_status_begin(choice->pairing_id, slot->request_id);
    if (began == MESH_STATUS_BEGIN_OK) {
        slot->used = true;
        memcpy(slot->pairing_id, choice->pairing_id,
               MESH_PAIRING_ID_HEX + 1u);
    } else if (began == MESH_STATUS_BEGIN_ROUTE_PENDING) {
        choice_cooldown->next_attempt = now + 1;
    } else {
        choice_cooldown->next_attempt = now + MESH_REFRESH_BACKOFF_S;
    }
}

static void refresh_tick(struct liveness_contract *contract)
{
    (void)contract;
    refresh_phase_set(REFRESH_PLUGIN_CACHE);
    mesh_status_plugins_cache_tick(); /* own mutex; file I/O outside g_refresh_lock */
    refresh_phase_set(REFRESH_LOCK);
    refresh_lock();
    struct boot_svc_ctx *svc = g_refresh_svc;
    if (!svc) {
        zcl_mutex_unlock(&g_refresh_lock);
        refresh_phase_set(REFRESH_IDLE);
        return;
    }
    int64_t now = (int64_t)platform_time_wall_time_t();
    refresh_phase_set(REFRESH_POLL);
    if (now > 0)
        refresh_poll(svc, now);
    refresh_phase_set(REFRESH_RESOURCES);
    bool admitted = now > 0 && refresh_resources_allow(svc);
    if (admitted) {
        refresh_begin_one(svc, now);
        refresh_schedule_toolchain();
    } else {
        supervisor_progress_idle(g_refresh_child);
    }
    zcl_mutex_unlock(&g_refresh_lock);
    refresh_phase_set(REFRESH_IDLE);
}

#ifdef ZCL_TESTING
void boot_mesh_status_refresh_test_tick(void) { refresh_tick(&g_refresh_contract); }
#endif

void boot_mesh_status_refresh_start(struct boot_svc_ctx *svc)
{
    if (!svc)
        return;
    refresh_lock();
    if (g_refresh_child != SUPERVISOR_INVALID_ID || g_refresh_svc) {
        zcl_mutex_unlock(&g_refresh_lock);
        LOG_ERROR("net.mesh_status", "Status updates for paired computers are already running");
        return;
    }
    g_refresh_svc = svc;
    memset(g_refresh_slots, 0, sizeof(g_refresh_slots));
    memset(g_refresh_cooldowns, 0, sizeof(g_refresh_cooldowns));
    g_refresh_last_admit = 0;
    g_refresh_completed = 0;
    liveness_contract_init(&g_refresh_contract, "net.mesh_status_refresh");
    g_refresh_contract.on_tick = refresh_tick;
    supervisor_domains_init();
    g_refresh_child = supervisor_register_in_domain(g_net_sup,
                                                     &g_refresh_contract);
    if (g_refresh_child != SUPERVISOR_INVALID_ID) {
        supervisor_set_period(g_refresh_child, 1);
        supervisor_set_deadline(g_refresh_child, 30);
        supervisor_set_progress_exempt(
            g_refresh_child, "paired peers may be absent indefinitely");
        g_toolchain_stopping = false;
        refresh_ensure_toolchain_worker_locked();
    } else {
        g_refresh_svc = NULL;
        LOG_ERROR("net.mesh_status", "Could not start automatic status updates for paired computers; check the startup log for related errors");
    }
    zcl_mutex_unlock(&g_refresh_lock);
}

void boot_mesh_status_refresh_shutdown(void)
{
    refresh_lock();
    supervisor_child_id child = g_refresh_child;
    g_refresh_child = SUPERVISOR_INVALID_ID;
    g_refresh_svc = NULL;
    g_toolchain_stopping = true;
    g_toolchain_pending = false;
    zcl_cond_broadcast(&g_toolchain_cond);
    memset(g_refresh_slots, 0, sizeof(g_refresh_slots));
    memset(g_refresh_cooldowns, 0, sizeof(g_refresh_cooldowns));
    zcl_mutex_unlock(&g_refresh_lock);
    if (child != SUPERVISOR_INVALID_ID)
        supervisor_unregister(child);
    /* Bounded wait for the probe worker to observe stop; if a compiler
     * filesystem stalls, thread_registry_join_all enforces the final deadline. */
    bool still_active = false;
    for (int i = 0; i < 200; i++) {
        refresh_lock();
        still_active = g_toolchain_active;
        zcl_mutex_unlock(&g_refresh_lock);
        if (!still_active)
            break;
        platform_sleep_ms(10);
    }
    if (still_active)
        LOG_WARN("net.mesh_status", "Compiler probe worker did not exit within 2s; deferring to thread_registry bounded shutdown");
}
