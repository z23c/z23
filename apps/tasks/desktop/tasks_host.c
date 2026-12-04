/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: bounded window-owned worker for the trusted task store. */
#include "tasks_host.h"
#include "models/task_document.h"
#include "platform/path_compat.h"
#include "platform/private_directory.h"
#include "util/thread_registry.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

/* One host, one job. Only its worker accesses SQLite; the UI joins each job. */
// supervisor-ok:window-owned-bounded-save
struct tasks_host {
    pthread_t thread;
    atomic_bool completed;
    bool open, pending;
    char directory[4096], title[TA_TITLE];
    uint64_t revision, id;
    enum tasks_action action;
    enum tasks_result result;
    struct tasks_view view;
};
static struct tasks_host instance;

static struct zcl_result open_store(struct tasks_host *host, struct package_resident_store *store)
{
    char package_directory[4096];
    int n = snprintf(package_directory, sizeof(package_directory), "%s/zcode", host->directory);
    if (n < 0 || (size_t)n >= sizeof(package_directory) ||
        !platform_private_directory_ensure(host->directory) ||
        !platform_private_directory_ensure(package_directory))
        return ZCL_ERR(-1, "Tasks could not open its private folder. Check folder permissions and available storage, then try again.");
    return package_resident_store_open_task_app(store, host->directory, "local/tasks");
}

static void *host_job(void *opaque)
{
    struct tasks_host *host = opaque;
    struct package_resident_store store = {0};
    struct task_document document;
    struct zcl_result r = open_store(host, &store);
    if (r.ok && host->action == TASKS_READ) r = task_document_read(&store, &document);
    else if (r.ok) {
        static const enum task_document_action actions[] = {
            TASK_DOCUMENT_ADD, TASK_DOCUMENT_COMPLETE, TASK_DOCUMENT_REOPEN, TASK_DOCUMENT_UNDO
        };
        r = task_document_apply(&store, host->revision, actions[host->action - TASKS_ADD],
                                host->id, host->title, &document);
    }
    host->result = r.ok ? TASKS_OK : r.code == TASK_DOCUMENT_STALE ? TASKS_STALE : TASKS_ERROR;
    if (host->result == TASKS_STALE) {
        r = task_document_read(&store, &document);
        if (!r.ok) host->result = TASKS_ERROR;
    }
    if (host->result != TASKS_ERROR) {
        host->view.state = document.state;
        host->view.can_undo = document.can_undo;
    }
    if (store.db) {
        struct zcl_result closed = package_resident_store_close(&store);
        if (!closed.ok) host->result = TASKS_ERROR;
    }
    atomic_store_explicit(&host->completed, true, memory_order_release);
    return NULL;
}

bool tasks_host_submit(struct tasks_host *host, uint64_t revision,
    enum tasks_action action, uint64_t id, const char *title)
{
    if (!host || !host->open || host->pending || action < TASKS_READ || action > TASKS_UNDO ||
        (title && strlen(title) >= sizeof(host->title))) return false;
    host->revision = revision; host->action = action; host->id = id;
    (void)snprintf(host->title, sizeof(host->title), "%s", title ? title : "");
    atomic_store_explicit(&host->completed, false, memory_order_relaxed);
    // thread-supervision-ok:bounded-one-shot window joins its SQLite worker
    if (thread_registry_spawn("tasks-save", host_job, host, &host->thread)) return false;
    host->pending = true;
    return true;
}

struct tasks_host *tasks_host_open(const char *directory)
{
    if (instance.open || !directory || !platform_path_is_absolute(directory) ||
        strlen(directory) >= sizeof(instance.directory)) return NULL;
    (void)snprintf(instance.directory, sizeof(instance.directory), "%s", directory);
    instance.open = true;
    if (!tasks_host_submit(&instance, 0, TASKS_READ, 0, NULL)) {
        instance.open = false;
        return NULL;
    }
    return &instance;
}

bool tasks_host_poll(struct tasks_host *host, enum tasks_action *action,
    enum tasks_result *result, struct tasks_view *out)
{
    if (!host || !host->pending || !atomic_load_explicit(&host->completed, memory_order_acquire))
        return false;
    if (pthread_join(host->thread, NULL)) return false;
    host->pending = false;
    *action = host->action; *result = host->result; *out = host->view;
    return true;
}

bool tasks_host_close(struct tasks_host *host)
{
    if (!host || !host->open) return false;
    if (host->pending && pthread_join(host->thread, NULL)) return false;
    bool ok = !host->pending || host->result != TASKS_ERROR;
    host->pending = false; host->open = false;
    return ok;
}
