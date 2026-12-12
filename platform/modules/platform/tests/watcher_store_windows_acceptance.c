/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Verify durable watcher ownership records on Windows. */
#include "platform/private_directory.h"
#include "platform/watcher_store.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <stdio.h>
#include <string.h>
#include <windows.h>

static bool runtime_is_wine(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    return ntdll && GetProcAddress(ntdll, "wine_get_version") != NULL;
}

static int fail(const char *message)
{
    fprintf(stderr, "watcher_store_acceptance: %s\n", message);
    return 1;
}

struct ws_ctx {
    wchar_t root[MAX_PATH], spoof[MAX_PATH], link[MAX_PATH];
    HANDLE spoof_handle;
    bool residue_created;
    char root_utf8[MAX_PATH * 3];
    struct platform_watcher_store owner, observer;
    struct platform_watcher_record_identity starting, ready;
    char body[32];
    size_t length;
};

static const char ws_first[] = "starting", ws_second[] = "ready";

static bool ws_fixture_paths(struct ws_ctx *c)
{
    wchar_t temp[MAX_PATH];
    return GetTempPathW(MAX_PATH, temp) &&
           swprintf(c->root, MAX_PATH, L"%lsz23-watcher-store-%lu-%llu", temp,
                    (unsigned long)GetCurrentProcessId(),
                    (unsigned long long)GetTickCount64()) > 0 &&
           swprintf(c->spoof, MAX_PATH, L"%ls\\spoof.record", c->root) > 0 &&
           swprintf(c->link, MAX_PATH, L"%ls\\link.record", c->root) > 0;
}

static bool ws_private_root_create(struct ws_ctx *c)
{
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, c->root, -1,
                               c->root_utf8, sizeof(c->root_utf8), NULL,
                               NULL) &&
           platform_private_directory_create(c->root_utf8);
}

static bool ws_exclusive_busy_ok(struct ws_ctx *c)
{
    return platform_watcher_store_open(&c->owner, c->root_utf8) ==
               PLATFORM_WATCHER_STORE_OK &&
           platform_watcher_store_open(&c->observer, c->root_utf8) ==
               PLATFORM_WATCHER_STORE_OK &&
           platform_watcher_store_try_acquire(&c->owner, "watch.lock", true) ==
               PLATFORM_WATCHER_STORE_OK &&
           platform_watcher_store_try_acquire(&c->observer, "watch.lock",
                                              false) ==
               PLATFORM_WATCHER_STORE_BUSY;
}

static bool ws_stable_busy_read_ok(struct ws_ctx *c)
{
    return platform_watcher_store_read_while_busy(
               &c->observer, "watch.lock", "watch.record", c->body,
               sizeof(c->body), &c->length, NULL) ==
               PLATFORM_WATCHER_STORE_OK &&
           c->length == sizeof(ws_first) - 1 &&
           memcmp(c->body, ws_first, c->length) == 0;
}

static bool ws_atomic_update_ok(struct ws_ctx *c)
{
    return platform_watcher_store_publish(&c->owner, "watch.record", ws_second,
                                          sizeof(ws_second) - 1, &c->starting,
                                          &c->ready) ==
               PLATFORM_WATCHER_STORE_OK &&
           platform_watcher_store_retire_exact(&c->owner, "watch.record",
                                               &c->starting) ==
               PLATFORM_WATCHER_STORE_REFUSED;
}

static bool ws_spoof_fixture_create(struct ws_ctx *c)
{
    /* Allow the store's normal open. Retain this exact file for removal:
     * its deliberately inherited ACL must fail the private unlink check. */
    c->spoof_handle = CreateFileW(c->spoof, GENERIC_WRITE | DELETE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD written = 0;
    return c->spoof_handle != INVALID_HANDLE_VALUE &&
           WriteFile(c->spoof_handle, ws_first, sizeof(ws_first) - 1, &written, NULL) &&
           written == sizeof(ws_first) - 1;
}

static bool ws_spoof_refused(struct ws_ctx *c)
{
    return platform_watcher_store_read_while_busy(
               &c->observer, "watch.lock", "spoof.record", c->body,
               sizeof(c->body), &c->length, NULL) ==
           PLATFORM_WATCHER_STORE_REFUSED;
}

static bool ws_reparse_refused(struct ws_ctx *c)
{
    DWORD link_flags = 0;
#ifdef SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
    link_flags |= SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
#endif
    if (CreateSymbolicLinkW(c->link, c->spoof, link_flags)) {
        enum platform_watcher_store_result linked =
            platform_watcher_store_read_while_busy(
                &c->observer, "watch.lock", "link.record", c->body,
                sizeof(c->body), &c->length, NULL);
        return DeleteFileW(c->link) && linked == PLATFORM_WATCHER_STORE_REFUSED;
    }
    return true;
}

static bool ws_residue_fixture_create(struct ws_ctx *c)
{
    struct platform_directory_child residue;
    platform_directory_child_init(&residue);
    if (!platform_directory_child_create(&c->owner.directory,
                                          ".watcher-crash.tmp", &residue))
        return false;
    platform_directory_child_close(&residue);
    c->residue_created = true;
    return true;
}

static bool ws_residue_isolated_and_retired(struct ws_ctx *c)
{
    memset(c->body, 0, sizeof(c->body));
    return platform_watcher_store_read_while_busy(
               &c->observer, "watch.lock", "watch.record", c->body,
               sizeof(c->body), &c->length, NULL) ==
               PLATFORM_WATCHER_STORE_OK &&
           c->length == sizeof(ws_second) - 1 &&
           memcmp(c->body, ws_second, c->length) == 0 &&
           platform_watcher_store_retire_exact(&c->owner, "watch.record",
                                               &c->ready) ==
               PLATFORM_WATCHER_STORE_OK;
}

static bool ws_idle_after_release(struct ws_ctx *c)
{
    platform_watcher_store_release(&c->owner);
    return platform_watcher_store_read_while_busy(
               &c->observer, "watch.lock", "watch.record", c->body,
               sizeof(c->body), &c->length, NULL) ==
           PLATFORM_WATCHER_STORE_IDLE;
}

static bool ws_cleanup(struct ws_ctx *c)
{
    bool ok = true;
    if (c->spoof_handle != INVALID_HANDLE_VALUE) {
        FILE_DISPOSITION_INFO disposition = {.DeleteFile = TRUE};
        if (!SetFileInformationByHandle(c->spoof_handle, FileDispositionInfo,
                                        &disposition, sizeof(disposition)))
            ok = false;
        if (!CloseHandle(c->spoof_handle)) ok = false;
    }
    bool had_lock = c->owner.owns || c->starting.size != 0;
    if (c->owner.owns) {
        const struct platform_watcher_record_identity *record =
            c->ready.size ? &c->ready : &c->starting;
        if (record->size && platform_watcher_store_retire_exact(
                &c->owner, "watch.record", record) != PLATFORM_WATCHER_STORE_OK)
            ok = false;
        platform_watcher_store_release(&c->owner);
    }
    if (c->residue_created && !platform_directory_child_unlink(
            &c->owner.directory, ".watcher-crash.tmp", false))
        ok = false;
    if (had_lock && !platform_directory_child_unlink(&c->owner.directory, "watch.lock", false))
        ok = false;
    platform_watcher_store_close(&c->observer);
    platform_watcher_store_close(&c->owner);
    return platform_private_directory_remove_empty(c->root_utf8) && ok;
}

static const char *ws_check_store(struct ws_ctx *c)
{
    const char *error = NULL;
    if (!ws_exclusive_busy_ok(c))
        error = "exclusive busy ownership failed";
    else if (platform_watcher_store_publish(&c->owner, "watch.record", ws_first,
            sizeof(ws_first) - 1, NULL, &c->starting) != PLATFORM_WATCHER_STORE_OK)
        error = "initial publication failed";
    else if (!ws_stable_busy_read_ok(c))
        error = "stable busy read failed";
    else if (!ws_atomic_update_ok(c))
        error = "atomic update/stale identity refusal failed";
    else if (!ws_spoof_fixture_create(c))
        error = "spoof fixture failed";
    else if (!ws_spoof_refused(c))
        error = "inherited/spoof ACL accepted";
    else if (!ws_reparse_refused(c))
        error = "record reparse refusal or link cleanup failed";
    else if (!ws_residue_fixture_create(c))
        error = "crash residue fixture failed";
    else if (!ws_residue_isolated_and_retired(c))
        error = "residue isolation/exact retirement failed";
    else if (!ws_idle_after_release(c))
        error = "idle classification failed";
    return error;
}

int main(void)
{
    struct ws_ctx c = {.spoof_handle = INVALID_HANDLE_VALUE};
    if (!ws_fixture_paths(&c))
        return fail("fixture path failed");
    if (!ws_private_root_create(&c)) {
        if (runtime_is_wine()) {
            fputs("watcher_store_acceptance: REFUSE: Wine cannot prove native "
                  "SID/DACL semantics\n", stderr);
            return 77;
        }
        return fail("private root create failed");
    }

    platform_watcher_store_init(&c.owner);
    platform_watcher_store_init(&c.observer);
    const char *error = ws_check_store(&c);
    bool cleaned = ws_cleanup(&c);
    if (error) return fail(error);
    if (!cleaned) return fail("fixture cleanup failed");
    puts("watcher_store_acceptance: PASS");
    return 0;
}
