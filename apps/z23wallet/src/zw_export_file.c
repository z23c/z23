/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: stage a complete transaction report and publish to the owner's selected destination. */
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#include "platform/private_file.h"
#include "zw.h"

static bool publish_new(struct platform_private_staging *stage, const char *parent, const char *destination)
{
    char staging[ZW_CSV_PATH + 80];
    int n = snprintf(staging, sizeof(staging), "%s/%s", parent, stage->leaf);
    bool exists = false;
    return n > 0 && (size_t)n < sizeof(staging) &&
           platform_private_file_publish_no_clobber(&stage->file, staging, destination, &exists) &&
           !exists && platform_private_parent_flush(parent);
}

static const char *destination_leaf(const char *resolved)
{
    const char *leaf = strrchr(resolved, '/');
#if defined(_WIN32)
    const char *backslash = strrchr(resolved, '\\');
    if (!leaf || (backslash && backslash > leaf)) leaf = backslash;
#endif
    return leaf && leaf[1] ? leaf + 1 : NULL;
}

bool zw_activity_export_selected(const struct zw_model *report, const char *path, bool create_only,
                                 bool (*before_replace)(void *), void *ctx)
{
    if (!zw_activity_complete(report->act)) return false;
    char resolved[ZW_CSV_PATH], parent[ZW_CSV_PATH];
    if (!platform_private_destination_resolve(path, resolved, sizeof(resolved), parent, sizeof(parent))) return false;
    const char *leaf = destination_leaf(resolved);
    if (!leaf) return false;

    static atomic_uint sequence;
    char tmp[80];
    snprintf(tmp, sizeof(tmp), ".z23-stage-%016llx-%08x.tmp", (unsigned long long)zw_monotonic_ms(),
             atomic_fetch_add(&sequence, 1u));
    struct platform_private_staging stage;
    platform_private_staging_init(&stage);
    if (!platform_private_staging_create(&stage, parent, tmp)) return false;
    bool ok = zw_activity_csv_write(&stage.file, report);
    if (ok && !create_only && before_replace)
        ok = platform_private_file_flush(&stage.file) && before_replace(ctx);
    if (ok) ok = create_only ? publish_new(&stage, parent, resolved)
                             : platform_private_staging_replace(&stage, leaf);
    if (!ok) {
        /* A successful rename closes the staged handle before the final
         * directory barrier. Retire only an uncommitted stage. */
        if (stage.file.native != UINTPTR_MAX) (void)platform_private_staging_retire(&stage);
        zw_log("could not complete atomic file publication");
    }
    platform_private_staging_close(&stage);
    return ok;
}

#if defined(_WIN32)
#include <windows.h>
#include <commdlg.h>

/* Hold the exact existing report against writes and renames from before the
 * user's overwrite decision through the staging flush. Release immediately
 * before atomic replacement, which requires a closed destination on Windows. */
static bool release_report(void *ctx)
{
    struct zw_csv_destination *dst = ctx;
    bool ok = CloseHandle(dst->held) != 0;
    dst->held = NULL;
    return ok;
}

static enum zw_csv_selection hold_destination(HWND owner, const wchar_t *selected, struct zw_csv_destination *dst)
{
    HANDLE held = CreateFileW(selected, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                              FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (held == INVALID_HANDLE_VALUE) {
        if (GetLastError() != ERROR_FILE_NOT_FOUND) return ZW_CSV_ERROR;
        return ZW_CSV_SELECTED;
    }
    BY_HANDLE_FILE_INFORMATION info;
    enum zw_csv_selection result = ZW_CSV_ERROR;
    if (GetFileInformationByHandle(held, &info) &&
        !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        int answer = MessageBoxW(owner, selected, L"Replace this existing transaction export?",
                                 MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
        if (answer == IDNO) result = ZW_CSV_CANCELLED;
        if (answer == IDYES) { dst->held = held; return ZW_CSV_SELECTED; }
    }
    CloseHandle(held);
    return result;
}
#endif
void zw_export_close(struct zw_csv_destination *dst)
{
#if defined(_WIN32)
    if (dst->held) (void)release_report(dst);
#endif
    dst->path[0] = 0;
}

bool zw_export_publish(struct zw_csv_destination *dst, const struct zw_model *active, struct zw_activity *history)
{
    const struct zw_model report = {.act = history, .testnet = zw_test_coin_units(active)};
#if defined(_WIN32)
    if (dst->held) return zw_activity_export_selected(&report, dst->path, false, release_report, dst);
#endif
    return zw_activity_export_selected(&report, dst->path, true, NULL, NULL);
}

enum zw_csv_selection zw_export_csv_dialog(struct gui_window *win, struct zw_csv_destination *dst)
{
#if defined(_WIN32)
    /* The active window belongs to this UI thread. The Win32 backend stores
     * the gui_window passed to CreateWindowExW as its window user data. */
    HWND owner = GetActiveWindow();
    char name[64];
    wchar_t selected[32768];
    if (!owner || GetWindowLongPtrW(owner, GWLP_USERDATA) != (LONG_PTR)win ||
        !zw_activity_export_name(name, sizeof(name)) ||
        !zw_widen(name, selected, 32768, true))
        return ZW_CSV_ERROR;
    OPENFILENAMEW ofn = {
        .lStructSize = sizeof(ofn), .hwndOwner = owner, .lpstrTitle = L"Export transactions",
        .lpstrDefExt = L"csv", .lpstrFilter = L"CSV file (*.csv)\0*.csv\0",
        .lpstrFile = selected, .nMaxFile = sizeof(selected) / sizeof(*selected),
        .Flags = OFN_EXPLORER | OFN_NOTESTFILECREATE | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT
    };
    if (!GetSaveFileNameW(&ofn)) return CommDlgExtendedError() ? ZW_CSV_ERROR : ZW_CSV_CANCELLED;
    if (!zw_narrow(selected, dst->path, sizeof(dst->path), true))
        return ZW_CSV_ERROR;
    return hold_destination(owner, selected, dst);
#else
    (void)win;
    (void)dst;
    return ZW_CSV_ERROR;
#endif
}

enum zw_csv_selection zw_backup_file_dialog(struct gui_window *win, char path[ZW_PATH])
{
#if defined(_WIN32)
    HWND owner = GetActiveWindow();
    if (!owner || GetWindowLongPtrW(owner, GWLP_USERDATA) != (LONG_PTR)win) return ZW_CSV_ERROR;
    wchar_t selected[ZW_PATH] = L"wallet-backup.dat";
    OPENFILENAMEW ofn = {
        .lStructSize = sizeof(ofn), .hwndOwner = owner, .lpstrTitle = L"Backup wallet file",
        .lpstrDefExt = L"dat", .lpstrFilter = L"Wallet backup (*.dat)\0*.dat\0",
        .lpstrFile = selected, .nMaxFile = ZW_PATH,
        .Flags = OFN_EXPLORER | OFN_NOTESTFILECREATE | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT
    };
    if (!GetSaveFileNameW(&ofn)) return CommDlgExtendedError() ? ZW_CSV_ERROR : ZW_CSV_CANCELLED;
    return zw_narrow(selected, path, ZW_PATH, true) ? ZW_CSV_SELECTED : ZW_CSV_ERROR;
#else
    (void)win;
    (void)path;
    return ZW_CSV_ERROR;
#endif
}
