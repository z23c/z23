/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pin a qualified Windows parent and its exact private child for
 * startup consumers which later reopen files by path. */
#include "directory_path_pin_internal.h"
#if defined(_WIN32)
#include "platform/path_compat.h"
#include "platform/windows_path.h"
#include "private_acl_internal.h"
#include "base/safe_alloc.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

struct path_pin_state {
    size_t count;
    wchar_t *parent;
    HANDLE child;
    char leaf[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u];
    HANDLE components[];
};

static bool path_ace_safe(const ACE_HEADER *header, PSID user,
                          bool allow_installer, DWORD unsafe)
{
    if (header->AceFlags & INHERIT_ONLY_ACE) return true;
    if (header->AceType == ACCESS_DENIED_ACE_TYPE) return true;
    if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
    const ACCESS_ALLOWED_ACE *ace = (const ACCESS_ALLOWED_ACE *)header;
    return !(ace->Mask & unsafe) ||
           platform_private_acl_path_sid_trusted((PSID)&ace->SidStart, user,
                                                 allow_installer);
}

static bool path_acl_safe(HANDLE h, PSID user, bool parent)
{
    PSID owner = NULL;
    PACL dacl = NULL;
    struct platform_private_acl_snapshot snapshot;
    DWORD unsafe = DELETE | FILE_DELETE_CHILD | WRITE_OWNER | WRITE_DAC | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA |
                   GENERIC_WRITE | GENERIC_ALL;
    if (parent) unsafe |= FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY;
    bool ok = platform_private_acl_read(h, &snapshot, &owner, &dacl) &&
              platform_private_acl_path_sid_trusted(owner, user, !parent);
    for (DWORD i = 0; ok && i < dacl->AceCount; ++i) {
        void *raw = NULL;
        ok = GetAce(dacl, i, &raw) && path_ace_safe(raw, user, !parent, unsafe);
    }
    platform_private_acl_release(&snapshot);
    return ok;
}

static bool path_name_matches(HANDLE h, const wchar_t *path)
{
    wchar_t actual[32768];
    DWORD count = GetFinalPathNameByHandleW(h, actual, 32768,
                                            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    return count && count < 32768 && wcscmp(actual, path) == 0;
}
static bool path_component_add(struct path_pin_state *s, const wchar_t *path,
                               PSID user, bool parent)
{
    HANDLE h = CreateFileW(path, FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info;
    bool ok = GetFileInformationByHandle(h, &info) &&
              (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
              !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT);
    if (ok && user)
        ok = path_acl_safe(h, user, parent) &&
             (!parent || path_name_matches(h, path));
    if (ok) s->components[s->count++] = h;
    else CloseHandle(h);
    return ok;
}

static bool path_pin_file_add(struct path_pin_state *s, const wchar_t *path)
{
    HANDLE h = CreateFileW(path, FILE_READ_DATA | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info;
    bool ok = GetFileInformationByHandle(h, &info) &&
              !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT));
    if (ok) s->components[s->count++] = h;
    else CloseHandle(h);
    return ok;
}

void platform_directory_path_pin_close(struct platform_directory_path_pin *pin)
{
    struct path_pin_state *s = pin ? pin->state : NULL;
    if (!s) return;
    if (s->child) CloseHandle(s->child);
    while (s->count) CloseHandle(s->components[--s->count]);
    free(s->parent);
    free(s);
    pin->state = NULL;
}

static bool path_pin_walk(struct path_pin_state *s, wchar_t *path, PSID user)
{
    /* Drive root includes its trailing separator. Open from the root down
     * while each earlier directory remains held without delete sharing. */
    for (wchar_t *end = path + 7; ; ) {
        wchar_t saved = *end;
        *end = 0;
        bool ok = !saved && !user
            ? path_pin_file_add(s, path)
            : path_component_add(s, path, user, !saved);
        *end = saved;
        if (!ok || !saved) return ok;
        wchar_t *start = end + (saved == L'\\');
        if (!*start || *start == L'\\') return false;
        end = wcschr(start, L'\\');
        if (!end) end = start + wcslen(start);
    }
}

static bool path_pin_prepare(const char *canonical_parent, wchar_t path[32768])
{
    if (!canonical_parent || strlen(canonical_parent) < 3u ||
        canonical_parent[1] != ':' || canonical_parent[2] != '\\' ||
        strchr(canonical_parent, '/') ||
        !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, canonical_parent, -1, path + 4, 32764) ||
        platform_windows_dot_component(path + 7)) return false;
    wmemcpy(path, L"\\\\?\\", 4);
    return true;
}

static struct path_pin_state *path_pin_alloc(const wchar_t *path)
{
    size_t n = 2;
    for (const wchar_t *p = path + 7; *p; ++p) if (*p == L'\\') ++n;
    return zcl_calloc(1, sizeof(struct path_pin_state) + n * sizeof(HANDLE), "directory_path_pin");
}

static bool path_pin_observe_prepare(const char *input, wchar_t path[32768])
{
    if (!input || !platform_path_drive_absolute(input)) return false;
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input, -1, path, 32768);
    if (n <= 0) return false;
    for (wchar_t *p = path; *p; ++p)
        if (*p == L'/') *p = L'\\';
    return !platform_windows_dot_component(path + 3) &&
           platform_windows_prefix_extended(path, (DWORD)(n - 1));
}

bool platform_directory_path_pin_observe_file(const char *input, struct platform_directory_path_pin *pin)
{
    wchar_t path[32768];
    if (!pin || pin->state || !path_pin_observe_prepare(input, path)) return false;
    struct path_pin_state *s = path_pin_alloc(path);
    if (!s) return false;
    pin->state = s;
    bool ok = path_pin_walk(s, path, NULL);
    if (!ok) platform_directory_path_pin_close(pin);
    return ok;
}

bool platform_directory_path_pin_parent(const char *canonical_parent,
                                        struct platform_directory_path_pin *pin)
{
    wchar_t path[32768];
    if (!pin || pin->state || !path_pin_prepare(canonical_parent, path)) return false;
    struct path_pin_state *s = path_pin_alloc(path);
    if (!s) return false;
    pin->state = s;
    size_t bytes = (wcslen(path) + 1u) * sizeof(*path);
    s->parent = zcl_malloc(bytes, "directory_pin_parent_name");
    if (!s->parent) { platform_directory_path_pin_close(pin); return false; }
    memcpy(s->parent, path, bytes);
    PSID user = platform_private_acl_process_user_sid();
    bool ok = user && path_pin_walk(s, path, user);
    if (!ok) platform_directory_path_pin_close(pin);
    return ok;
}

struct platform_directory_transaction platform_directory_path_pin_borrow_parent(
    const struct platform_directory_path_pin *pin)
{
    const struct path_pin_state *s = pin ? pin->state : NULL;
    return (struct platform_directory_transaction){
        .native = s && s->count ? (uintptr_t)s->components[s->count - 1] : UINTPTR_MAX};
}

static HANDLE path_pin_child_name(const wchar_t *parent, const char *leaf)
{
    wchar_t path[32768], name[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u];
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, leaf, -1,
                             name, PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u)) return INVALID_HANDLE_VALUE;
    size_t len = wcslen(parent);
    if (swprintf(path, 32768, L"%ls%ls%ls", parent, parent[len-1] == L'\\' ? L"" : L"\\", name) <= 0)
        return INVALID_HANDLE_VALUE;
    HANDLE h = CreateFileW(path, FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h != INVALID_HANDLE_VALUE && !path_name_matches(h, path)) {
        CloseHandle(h);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

static bool path_child_bound(HANDLE pinned, struct platform_directory_transaction *child)
{
    struct platform_directory_transaction pin = { .native = (uintptr_t)pinned };
    struct platform_directory_identity expected, opened;
    return platform_directory_transaction_identity(&pin, &expected) &&
           platform_directory_transaction_identity(child, &opened) &&
           expected.volume == opened.volume && expected.file_low == opened.file_low &&
           expected.file_high == opened.file_high;
}
static bool path_child_request_valid(const struct path_pin_state *s, const char *leaf,
                                     const struct platform_directory_transaction *child)
{
    return s && s->count && child && child->native == UINTPTR_MAX && leaf &&
           (!s->child || !strcmp(leaf, s->leaf));
}
enum platform_directory_result platform_directory_path_pin_child(
    struct platform_directory_path_pin *pin, const char *leaf, bool create,
    struct platform_directory_transaction *child)
{
    struct path_pin_state *s = pin ? pin->state : NULL;
    if (!path_child_request_valid(s, leaf, child)) return PLATFORM_DIRECTORY_INVALID;
    struct platform_directory_transaction parent = platform_directory_path_pin_borrow_parent(pin);
    enum platform_directory_result rc = create
        ? platform_directory_transaction_create_child(&parent, leaf, child)
        : platform_directory_transaction_open_child(&parent, leaf, false, child);
    if (rc != PLATFORM_DIRECTORY_OK) return rc;
    HANDLE pinned = s->child ? s->child : path_pin_child_name(s->parent, leaf);
    if (pinned != INVALID_HANDLE_VALUE && path_child_bound(pinned, child) &&
        (!create || platform_directory_transaction_flush(&parent))) {
        s->child = pinned;
        memcpy(s->leaf, leaf, strlen(leaf) + 1u);
        return PLATFORM_DIRECTORY_OK;
    }
    if (!s->child && pinned != INVALID_HANDLE_VALUE) CloseHandle(pinned);
    platform_directory_transaction_close(child);
    return PLATFORM_DIRECTORY_REFUSED;
}
#else
typedef int platform_directory_path_pin_nonempty_translation_unit;
#endif
