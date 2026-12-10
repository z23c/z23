/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Verify retained private-directory transactions on Windows. */
#include "platform/directory_transaction.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#if defined(_WIN32)
#include <windows.h>
#endif

static bool invalid_destination_case(const char *path, size_t resolved_cap,
                                      size_t parent_cap)
{
    char resolved[8] = "saved", parent[8] = "saved";
    errno = 0;
    if (platform_private_destination_resolve(path, resolved, resolved_cap,
                                              parent, parent_cap)) return false;
#if defined(_WIN32)
    if (GetLastError() != ERROR_INVALID_PARAMETER) return false;
#else
    if (errno != EINVAL) return false;
#endif
    return !strcmp(resolved, "saved") && !strcmp(parent, "saved");
}

static bool invalid_arguments(void)
{
    return invalid_destination_case(NULL, 8, 8) &&
           invalid_destination_case("", 8, 8) &&
           invalid_destination_case("leaf", 0, 8) &&
           invalid_destination_case("leaf", 8, 0);
}

static bool null_outputs(void)
{
    char buffer[8] = "saved";
    errno = 0;
    if (platform_private_destination_resolve("leaf", NULL, 8, buffer, 8))
        return false;
    if (errno != EINVAL || strcmp(buffer, "saved")) return false;
    errno = 0;
    return !platform_private_destination_resolve("leaf", buffer, 8, NULL, 8) &&
           errno == EINVAL && !strcmp(buffer, "saved");
}

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>
#include <sddl.h>
#include <aclapi.h>

static int fail(const char *phase)
{
    fprintf(stderr, "directory_transaction_acceptance: FAIL: %s (%lu)\n",
            phase, (unsigned long)GetLastError());
    return 1;
}

static bool names_are(const struct platform_directory_names *names,
                      const char *first, const char *second)
{
    return names && names->count == 2 &&
           strcmp(names->items[0], first) == 0 &&
           strcmp(names->items[1], second) == 0;
}

static bool same_identity(const struct platform_directory_child_info *left,
                          const struct platform_directory_child_info *right)
{
    return left && right && left->volume == right->volume &&
           left->file_low == right->file_low &&
           left->file_high == right->file_high;
}

struct io_task {
    struct platform_directory_child *child;
    uint64_t offset;
    char byte;
    int failed;
};

static DWORD WINAPI io_worker(void *opaque)
{
    struct io_task *task = opaque;
    char block[64], observed[64];
    memset(block, task->byte, sizeof(block));
    for (unsigned i = 0; i < 250; i++) {
        if (!platform_directory_child_write(task->child, block, sizeof(block),
                                            task->offset) ||
            platform_directory_child_read(task->child, observed,
                                           sizeof(observed), task->offset) !=
                (int64_t)sizeof(observed) ||
            memcmp(block, observed, sizeof(block)) != 0) {
            task->failed = 1;
            break;
        }
    }
    return 0;
}

/* Shared fixture capabilities remain live through the final cleanup.
 * In particular, I/O workers borrow tasks and concurrent from this storage. */
struct directory_fixture {
    wchar_t root_wide[MAX_PATH];
    char root[MAX_PATH * 3];
    const char *phase, *detail;
    struct platform_directory_transaction directory, move_destination;
    struct platform_directory_child stage, opened, occupied, replacement;
    struct platform_directory_child moved, move_probe, collision_source;
    struct platform_directory_child collision_destination, unknown_move;
    struct platform_directory_child concurrent;
    struct io_task tasks[4];
    char move_target_path[MAX_PATH];
    struct platform_directory_child_info moved_before;
};

static bool fixture_empty_except(struct directory_fixture *f)
{
    f->phase = "empty retained directory and exact pending file";
    const char *pending = ".z23-research-profile.pending";
    struct platform_directory_transaction *d = &f->directory;
    f->detail = "empty initial and invalid exception";
    if (!platform_directory_transaction_empty_except(d, NULL) ||
        !platform_directory_transaction_empty_except(d, pending) ||
        platform_directory_transaction_empty_except(d, "../escape") ||
        !platform_directory_child_create(d, pending, &f->stage)) return false;
    platform_directory_child_close(&f->stage);
    f->detail = "recognize exact pending file";
    bool exact = platform_directory_transaction_empty_except(d, pending) &&
        !platform_directory_transaction_empty_except(d, NULL) &&
        !platform_directory_transaction_empty_except(d, ".Z23-research-profile.pending");
    if (!exact || !platform_directory_child_create(d, "other", &f->stage)) return false;
    platform_directory_child_close(&f->stage);
    f->detail = "reject extra file";
    bool extra = !platform_directory_transaction_empty_except(d, pending);
    return platform_directory_child_unlink(d, "other", false) &&
        platform_directory_child_unlink(d, pending, false) && extra;
}

/* Turn the fixture subdirectory into a junction without requiring symlink privileges. */
static bool fixture_make_junction(const wchar_t *path, const wchar_t *target)
{
    struct {
        DWORD tag;
        USHORT length, reserved, substitute_offset, substitute_length, print_offset, print_length;
        wchar_t names[MAX_PATH * 2 + 8];
    } data = { .tag = IO_REPARSE_TAG_MOUNT_POINT };
    size_t count = wcslen(target);
    if (count >= MAX_PATH) return false;
    memcpy(data.names, L"\\??\\", 4 * sizeof(wchar_t));
    memcpy(data.names + 4, target, (count + 1) * sizeof(wchar_t));
    data.substitute_length = (USHORT)((count + 4) * sizeof(wchar_t));
    data.print_offset = data.substitute_length + sizeof(wchar_t);
    data.print_length = (USHORT)(count * sizeof(wchar_t));
    memcpy((BYTE *)data.names + data.print_offset, target, (count + 1) * sizeof(wchar_t));
    data.length = (USHORT)(8 + data.print_offset + data.print_length + sizeof(wchar_t));
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    bool ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, &data, 8u + data.length,
                              NULL, 0, &written, NULL) != 0;
    CloseHandle(h);
    return ok;
}

static bool fixture_empty_except_directory(struct directory_fixture *f)
{
    f->phase = "pending directory and junction are never empty";
    f->detail = "";
    wchar_t path[MAX_PATH];
    if (swprintf(path, MAX_PATH, L"%ls\\pending", f->root_wide) <= 0 ||
        !CreateDirectoryW(path, NULL)) return false;
    bool ok = !platform_directory_transaction_empty_except(&f->directory, "pending") &&
        fixture_make_junction(path, f->root_wide) &&
        !platform_directory_transaction_empty_except(&f->directory, "pending");
    return RemoveDirectoryW(path) && ok && platform_directory_transaction_empty_except(&f->directory, NULL);
}

static bool fixture_retained_scan(struct directory_fixture *f)
{
    f->phase = "scan the retained directory after the original path is replaced";
    wchar_t path[MAX_PATH], moved[MAX_PATH];
    if (swprintf(path, MAX_PATH, L"%ls\\scan", f->root_wide) <= 0 ||
        swprintf(moved, MAX_PATH, L"%ls\\scan-moved", f->root_wide) <= 0) return false;
    struct platform_directory_transaction original, replacement;
    platform_directory_transaction_init(&original);
    platform_directory_transaction_init(&replacement);
    bool ok = platform_directory_transaction_open_child(&f->directory, "scan", true, &original) ==
                  PLATFORM_DIRECTORY_OK &&
              platform_directory_child_create(&original, "existing", &f->stage);
    platform_directory_child_close(&f->stage);
    ok = ok && MoveFileW(path, moved) &&
        platform_directory_transaction_open_child(&f->directory, "scan", true, &replacement) == PLATFORM_DIRECTORY_OK &&
        platform_directory_transaction_empty_except(&replacement, NULL) &&
        !platform_directory_transaction_empty_except(&original, NULL);
    if (original.native != UINTPTR_MAX)
        ok = platform_directory_child_unlink(&original, "existing", true) && ok;
    platform_directory_transaction_close(&original);
    platform_directory_transaction_close(&replacement);
    return RemoveDirectoryW(path) && RemoveDirectoryW(moved) && ok;
}

static bool fixture_exact_io(struct directory_fixture *f)
{
    f->phase = "result/open-or-create/exact I/O";
    struct platform_directory_child opened_or_created;
    platform_directory_child_init(&opened_or_created);
    bool created = false;
    if (platform_directory_child_open_result(
            &f->directory, "missing", false, false, &opened_or_created, NULL) !=
            PLATFORM_DIRECTORY_MISSING ||
        platform_directory_child_open_result(
            &f->directory, "exact", true, true, &opened_or_created, &created) !=
            PLATFORM_DIRECTORY_OK || !created ||
        !platform_directory_child_write_exact(&opened_or_created, "exact", 5, 0) ||
        !platform_directory_child_flush(&opened_or_created))
        return false;
    char exact[5];
    if (!platform_directory_child_read_exact(&opened_or_created, exact, 5, 0) ||
        memcmp(exact, "exact", 5) != 0)
        return false;
    platform_directory_child_close(&opened_or_created);
    created = true;
    if (platform_directory_child_open_result(
            &f->directory, "exact", true, true, &opened_or_created, &created) !=
            PLATFORM_DIRECTORY_OK || created)
        return false;
    platform_directory_child_close(&opened_or_created);
    if (platform_directory_child_unlink_result(&f->directory, "exact") !=
            PLATFORM_DIRECTORY_OK ||
        platform_directory_child_unlink_result(&f->directory, "exact") !=
            PLATFORM_DIRECTORY_MISSING)
        return false;
    return true;
}

static bool fixture_nested(struct directory_fixture *f)
{
    f->phase = "nested retained transaction";
    f->detail = "open child directory";
    struct platform_directory_transaction nested;
    platform_directory_transaction_init(&nested);
    if (platform_directory_transaction_open_child(
            &f->directory, "nested", true, &nested) != PLATFORM_DIRECTORY_OK)
        return false;
    struct platform_directory_child nested_file;
    platform_directory_child_init(&nested_file);
    f->detail = "create/write/flush child file";
    if (!platform_directory_child_create(&nested, "child", &nested_file) ||
        !platform_directory_child_write_exact(&nested_file, "nested", 6, 0) ||
        !platform_directory_child_flush(&nested_file)) {
        platform_directory_child_close(&nested_file);
        platform_directory_transaction_close(&nested);
        return false;
    }
    platform_directory_child_close(&nested_file);
    f->detail = "unlink child file";
    if (platform_directory_child_unlink_result(&nested, "child") !=
        PLATFORM_DIRECTORY_OK) {
        platform_directory_transaction_close(&nested);
        return false;
    }
    platform_directory_transaction_close(&nested);
    f->detail = "remove child directory";
    char nested_path[MAX_PATH];
    if (snprintf(nested_path, sizeof(nested_path), "%s/nested", f->root) <= 0 ||
        !platform_private_directory_remove_empty(nested_path))
        return false;
    return true;
}

static bool fixture_locking(struct directory_fixture *f)
{
    f->phase = "retained exclusive lock";
    f->detail = "acquire parent-relative lock";
    struct platform_directory_lock lock;
    platform_directory_lock_init(&lock);
    if (platform_directory_lock_acquire(&f->directory, "state.lock", true,
            PLATFORM_DIRECTORY_LOCK_EXCLUSIVE, &lock) != PLATFORM_DIRECTORY_OK)
        return false;
    wchar_t executable[MAX_PATH], command[MAX_PATH * 4];
    f->detail = "construct lock contender command";
    if (!GetModuleFileNameW(NULL, executable, MAX_PATH) ||
        swprintf(command, sizeof(command) / sizeof(command[0]),
                 L"\"%ls\" --lock-child \"%ls\"", executable, f->root_wide) <= 0)
        return false;
    STARTUPINFOW startup = {.cb = sizeof(startup)};
    PROCESS_INFORMATION process = {0};
    f->detail = "start lock contender";
    if (!CreateProcessW(executable, command, NULL, NULL, FALSE,
                        CREATE_NO_WINDOW, NULL, NULL, &startup, &process))
        return false;
    CloseHandle(process.hThread);
    DWORD child_wait = WaitForSingleObject(process.hProcess, 10000);
    DWORD child_exit = UINT32_MAX;
    (void)GetExitCodeProcess(process.hProcess, &child_exit);
    CloseHandle(process.hProcess);
    if (child_wait != WAIT_OBJECT_0 ||
        child_exit != 10 + PLATFORM_DIRECTORY_REFUSED) {
        fprintf(stderr, "lock contender held: wait=%lu exit=%lu\n",
                (unsigned long)child_wait, (unsigned long)child_exit);
        return false;
    }
    f->detail = "release lock and start successful contender";
    platform_directory_lock_release(&lock);
    process = (PROCESS_INFORMATION){0};
    if (!CreateProcessW(executable, command, NULL, NULL, FALSE,
                        CREATE_NO_WINDOW, NULL, NULL, &startup, &process))
        return false;
    CloseHandle(process.hThread);
    child_wait = WaitForSingleObject(process.hProcess, 10000);
    child_exit = UINT32_MAX;
    (void)GetExitCodeProcess(process.hProcess, &child_exit);
    CloseHandle(process.hProcess);
    if (child_wait != WAIT_OBJECT_0 || child_exit != 0) {
        fprintf(stderr, "lock contender released: wait=%lu exit=%lu\n",
                (unsigned long)child_wait, (unsigned long)child_exit);
        return false;
    }
    f->detail = "unlink released lock file";
    if (platform_directory_child_unlink_result(&f->directory, "state.lock") !=
        PLATFORM_DIRECTORY_OK)
        return false;
    return true;
}

static bool fixture_publish_read(struct directory_fixture *f)
{
    static const char payload[] = "hello-directory-transaction";
    f->phase = "child create";
    if (!platform_directory_child_create(&f->directory, "alpha.stage", &f->stage))
        return false;
    f->phase = "child write";
    if (!platform_directory_child_write(&f->stage, payload, sizeof(payload) - 1, 0))
        return false;
    f->phase = "child flush";
    if (!platform_directory_child_flush(&f->stage)) return false;
    f->phase = "no-clobber publication";
    if (!platform_directory_child_replace(&f->directory, &f->stage, "alpha", true))
        return false;
    platform_directory_child_close(&f->stage);

    f->phase = "read/truncate/flush/info";
    char observed[sizeof(payload)] = {0};
    struct platform_directory_child_info info;
    if (!platform_directory_child_open(&f->directory, "alpha", &f->opened) ||
        platform_directory_child_read(&f->opened, observed, sizeof(payload) - 1, 0) !=
            (int64_t)(sizeof(payload) - 1) ||
        memcmp(observed, payload, sizeof(payload) - 1) != 0 ||
        !platform_directory_child_truncate(&f->opened, 5) ||
        !platform_directory_child_write(&f->opened, "!", 1, 5) ||
        !platform_directory_child_flush(&f->opened) ||
        !platform_directory_child_info(&f->opened, &info) || info.size != 6)
        return false;
    platform_directory_child_close(&f->opened);
    return true;
}

static bool fixture_concurrent_io(struct directory_fixture *f)
{
    f->phase = "concurrent positioned I/O";
    platform_directory_child_init(&f->concurrent);
    if (!platform_directory_child_create(&f->directory, "concurrent", &f->concurrent))
        return false;
    struct io_task initial_tasks[4] = {
        {&f->concurrent, 0, 'A', 0}, {&f->concurrent, 64, 'B', 0},
        {&f->concurrent, 128, 'C', 0}, {&f->concurrent, 192, 'D', 0}};
    memcpy(f->tasks, initial_tasks, sizeof(f->tasks));
    HANDLE threads[4] = {0};
    for (unsigned i = 0; i < 4; i++)
        threads[i] = CreateThread(NULL, 0, io_worker, &f->tasks[i], 0, NULL);
    DWORD waited = WaitForMultipleObjects(4, threads, TRUE, 30000);
    bool io_failed = waited != WAIT_OBJECT_0;
    for (unsigned i = 0; i < 4; i++) {
        if (threads[i]) CloseHandle(threads[i]);
        io_failed |= !threads[i] || f->tasks[i].failed;
    }
    if (io_failed || !platform_directory_child_flush(&f->concurrent)) {
        platform_directory_child_close(&f->concurrent);
        return false;
    }
    platform_directory_child_close(&f->concurrent);
    if (!platform_directory_child_unlink(&f->directory, "concurrent", false))
        return false;
    return true;
}

static bool fixture_replace(struct directory_fixture *f)
{
    f->phase = "no-clobber and replacement";
    if (!platform_directory_child_create(&f->directory, "occupied", &f->occupied) ||
        !platform_directory_child_write(&f->occupied, "old", 3, 0) ||
        !platform_directory_child_flush(&f->occupied))
        return false;
    platform_directory_child_close(&f->occupied);
    if (!platform_directory_child_create(&f->directory, "beta.stage", &f->replacement) ||
        !platform_directory_child_write(&f->replacement, "new", 3, 0) ||
        !platform_directory_child_flush(&f->replacement) ||
        platform_directory_child_replace(&f->directory, &f->replacement,
                                          "occupied", true) ||
        !platform_directory_child_replace(&f->directory, &f->replacement,
                                           "occupied", false))
        return false;
    platform_directory_child_close(&f->replacement);
    return true;
}

static bool fixture_move_setup(struct directory_fixture *f)
{
    f->phase = "retained cross-directory move";
    f->detail = "create retained destination";
    if (platform_directory_transaction_open_child(
            &f->directory, "move-target", true, &f->move_destination) !=
        PLATFORM_DIRECTORY_OK)
        return false;
    platform_directory_transaction_close(&f->move_destination);
    if (snprintf(f->move_target_path, sizeof(f->move_target_path),
                 "%s/move-target", f->root) <= 0)
        return false;
    f->detail = "reopen top-level retained destination";
    if (!platform_directory_transaction_open(&f->move_destination,
                                             f->move_target_path))
        return false;
    f->detail = "create retained source";
    if (!platform_directory_child_create(&f->directory, "move.stage", &f->moved) ||
        !platform_directory_child_write_exact(&f->moved, "move-payload", 12, 0) ||
        !platform_directory_child_flush(&f->moved))
        return false;
    if (!platform_directory_child_info(&f->moved, &f->moved_before))
        return false;
    return true;
}

static bool fixture_move_verify(struct directory_fixture *f)
{
    struct platform_directory_child_info moved_after;
    f->detail = "invalid destination leaf refusal";
    if (platform_directory_child_move_between(
            &f->directory, &f->moved, &f->move_destination, "name:stream", true) !=
            PLATFORM_DIRECTORY_INVALID ||
        strcmp(f->moved.leaf, "move.stage") != 0)
        return false;
    f->detail = "no-clobber move";
    if (platform_directory_child_move_between(
            &f->directory, &f->moved, &f->move_destination, "move.final", true) !=
            PLATFORM_DIRECTORY_OK ||
        strcmp(f->moved.leaf, "move.final") != 0)
        return false;
    if (platform_directory_child_open_result(
            &f->directory, "move.stage", false, false, &f->move_probe, NULL) !=
            PLATFORM_DIRECTORY_MISSING ||
        !platform_directory_child_open(&f->move_destination, "move.final",
                                       &f->move_probe) ||
        !platform_directory_child_info(&f->move_probe, &moved_after) ||
        !same_identity(&f->moved_before, &moved_after))
        return false;
    platform_directory_child_close(&f->move_probe);
    return true;
}

static bool fixture_collision(struct directory_fixture *f)
{
    f->detail = "cross-directory no-clobber collision";
    if (!platform_directory_child_create(
            &f->move_destination, "collision.final", &f->collision_destination) ||
        !platform_directory_child_write_exact(
            &f->collision_destination, "old", 3, 0) ||
        !platform_directory_child_flush(&f->collision_destination))
        return false;
    platform_directory_child_close(&f->collision_destination);
    if (!platform_directory_child_create(
            &f->directory, "collision.stage", &f->collision_source) ||
        !platform_directory_child_write_exact(&f->collision_source, "new", 3, 0) ||
        !platform_directory_child_flush(&f->collision_source))
        return false;
    struct platform_directory_child_info collision_before, collision_after;
    if (!platform_directory_child_info(&f->collision_source, &collision_before) ||
        platform_directory_child_move_between(
            &f->directory, &f->collision_source, &f->move_destination,
            "collision.final", true) != PLATFORM_DIRECTORY_EXISTS ||
        strcmp(f->collision_source.leaf, "collision.stage") != 0)
        return false;
    f->detail = "cross-directory replacement";
    if (platform_directory_child_move_between(
            &f->directory, &f->collision_source, &f->move_destination,
            "collision.final", false) != PLATFORM_DIRECTORY_OK ||
        !platform_directory_child_open(
            &f->move_destination, "collision.final", &f->collision_destination) ||
        !platform_directory_child_info(
            &f->collision_destination, &collision_after) ||
        !same_identity(&collision_before, &collision_after))
        return false;
    platform_directory_child_close(&f->collision_destination);
    return true;
}

static bool fixture_durability(struct directory_fixture *f)
{
    f->detail = "post-rename durability ambiguity";
    if (!platform_directory_child_create(
            &f->directory, "unknown.stage", &f->unknown_move) ||
        !platform_directory_child_write_exact(&f->unknown_move, "unknown", 7, 0) ||
        !platform_directory_child_flush(&f->unknown_move))
        return false;
    struct platform_directory_child_info unknown_before, unknown_after;
    if (!platform_directory_child_info(&f->unknown_move, &unknown_before))
        return false;
    platform_directory_child_move_test_fail_durability_once();
    if (platform_directory_child_move_between(
            &f->directory, &f->unknown_move, &f->move_destination,
            "unknown.final", true) != PLATFORM_DIRECTORY_OUTCOME_UNKNOWN ||
        strcmp(f->unknown_move.leaf, "unknown.final") != 0 ||
        platform_directory_child_open_result(
            &f->directory, "unknown.stage", false, false, &f->move_probe, NULL) !=
            PLATFORM_DIRECTORY_MISSING ||
        !platform_directory_child_open(
            &f->move_destination, "unknown.final", &f->move_probe) ||
        !platform_directory_child_info(&f->move_probe, &unknown_after) ||
        !same_identity(&unknown_before, &unknown_after))
        return false;
    platform_directory_child_close(&f->move_probe);
    if (!platform_directory_transaction_flush(&f->move_destination) ||
        !platform_directory_transaction_flush(&f->directory))
        return false;
    return true;
}

static bool fixture_move_cleanup(struct directory_fixture *f)
{
    platform_directory_child_close(&f->moved);
    platform_directory_child_close(&f->collision_source);
    platform_directory_child_close(&f->unknown_move);
    if (!platform_directory_child_unlink(
            &f->move_destination, "move.final", false) ||
        !platform_directory_child_unlink(
            &f->move_destination, "collision.final", false) ||
        !platform_directory_child_unlink(
            &f->move_destination, "unknown.final", false))
        return false;
    platform_directory_transaction_close(&f->move_destination);
    if (!platform_private_directory_remove_empty(f->move_target_path))
        return false;
    return true;
}

static bool fixture_listing(struct directory_fixture *f)
{
    f->phase = "sorted regular listing";
    struct platform_directory_names names;
    if (!platform_directory_transaction_list_regular(&f->directory, &names))
        return false;
    bool sorted = names_are(&names, "alpha", "occupied");
    platform_directory_names_free(&names);
    if (!sorted) return false;
    return true;
}

static bool fixture_invalid_leaf(struct directory_fixture *f)
{
    f->phase = "invalid leaf rejection";
    char overlong[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 2u];
    memset(overlong, 'x', sizeof(overlong) - 1u);
    overlong[sizeof(overlong) - 1u] = 0;
    static const char *const fixed_invalid[] = {
        "", ".", "..", "../x", "x/y", "x\\y", "name:stream",
        "trailing.", "trailing ", "CON", "NUL.txt", "COM1"};
    const size_t invalid_count =
        sizeof(fixed_invalid) / sizeof(fixed_invalid[0]) + 1u;
    for (size_t i = 0; i < invalid_count; i++) {
        const char *leaf = i < invalid_count - 1u ? fixed_invalid[i] : overlong;
        struct platform_directory_child bad;
        platform_directory_child_init(&bad);
        if (platform_directory_child_create(&f->directory, leaf, &bad)) {
            platform_directory_child_close(&bad);
            return false;
        }
    }
    return true;
}

static bool fixture_reparse(struct directory_fixture *f)
{
    f->phase = "reparse child refusal";
    wchar_t alpha_path[MAX_PATH], link_path[MAX_PATH];
    if (swprintf(alpha_path, MAX_PATH, L"%ls\\alpha", f->root_wide) <= 0 ||
        swprintf(link_path, MAX_PATH, L"%ls\\alpha-link", f->root_wide) <= 0)
        return false;
    if (CreateSymbolicLinkW(link_path, alpha_path,
                            SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        struct platform_directory_child link;
        platform_directory_child_init(&link);
        bool followed = platform_directory_child_open(&f->directory, "alpha-link",
                                                       &link);
        platform_directory_child_close(&link);
        DeleteFileW(link_path);
        if (followed) return false;
    }
    return true;
}

static bool fixture_non_file(struct directory_fixture *f)
{
    f->phase = "missing versus non-file refusal";
    wchar_t blocked[MAX_PATH];
    if (swprintf(blocked, MAX_PATH, L"%ls\\blocked", f->root_wide) <= 0 ||
        !CreateDirectoryW(blocked, NULL) ||
        platform_directory_child_unlink_result(&f->directory, "blocked") !=
            PLATFORM_DIRECTORY_REFUSED)
        return false;
    RemoveDirectoryW(blocked);
    return true;
}

static bool fixture_many(struct directory_fixture *f)
{
    f->phase = "multi-page sorted listing restart";
    enum { MANY_COUNT = 900 };
    for (unsigned i = 0; i < MANY_COUNT; i++) {
        char leaf[96];
        snprintf(leaf, sizeof(leaf),
                 "entry-%04u-abcdefghijklmnopqrstuvwxyz0123456789", i);
        struct platform_directory_child many;
        platform_directory_child_init(&many);
        if (!platform_directory_child_create(&f->directory, leaf, &many))
            return false;
        platform_directory_child_close(&many);
    }
    struct platform_directory_names first, second;
    if (!platform_directory_transaction_list_regular(&f->directory, &first) ||
        !platform_directory_transaction_list_regular(&f->directory, &second))
        return false;
    bool complete = first.count == MANY_COUNT + 2u &&
                    second.count == first.count;
    for (size_t i = 0; complete && i < first.count; i++) {
        complete = strcmp(first.items[i], second.items[i]) == 0 &&
                   (i == 0 || strcmp(first.items[i - 1], first.items[i]) < 0);
    }
    platform_directory_names_free(&second);
    platform_directory_names_free(&first);
    if (!complete) return false;
    for (unsigned i = 0; i < MANY_COUNT; i++) {
        char leaf[96];
        snprintf(leaf, sizeof(leaf),
                 "entry-%04u-abcdefghijklmnopqrstuvwxyz0123456789", i);
        if (!platform_directory_child_unlink(&f->directory, leaf, false))
            return false;
    }
    return true;
}

static bool fixture_flush(struct directory_fixture *f)
{
    f->phase = "flush and unlink";
    if (!platform_directory_transaction_flush(&f->directory) ||
        !platform_directory_child_unlink(&f->directory, "alpha", false) ||
        !platform_directory_child_unlink(&f->directory, "occupied", false) ||
        !platform_directory_child_unlink(&f->directory, "already-missing", true))
        return false;
    return true;
}

static int fixture_cleanup(struct directory_fixture *f, int result)
{
    platform_directory_child_close(&f->unknown_move);
    platform_directory_child_close(&f->collision_destination);
    platform_directory_child_close(&f->collision_source);
    platform_directory_child_close(&f->move_probe);
    platform_directory_child_close(&f->moved);
    platform_directory_child_close(&f->replacement);
    platform_directory_child_close(&f->occupied);
    platform_directory_child_close(&f->opened);
    platform_directory_child_close(&f->stage);
    if (f->move_destination.native != UINTPTR_MAX) {
        (void)platform_directory_child_unlink(
            &f->move_destination, "move.final", true);
        (void)platform_directory_child_unlink(
            &f->move_destination, "collision.final", true);
        (void)platform_directory_child_unlink(
            &f->move_destination, "unknown.final", true);
    }
    platform_directory_transaction_close(&f->move_destination);
    if (f->directory.native != UINTPTR_MAX) {
        (void)platform_directory_child_unlink(&f->directory, "alpha.stage", true);
        (void)platform_directory_child_unlink(&f->directory, "alpha", true);
        (void)platform_directory_child_unlink(&f->directory, "beta.stage", true);
        (void)platform_directory_child_unlink(&f->directory, "occupied", true);
        (void)platform_directory_child_unlink(&f->directory, "concurrent", true);
        (void)platform_directory_child_unlink(&f->directory, "exact", true);
        (void)platform_directory_child_unlink(&f->directory, "state.lock", true);
        (void)platform_directory_child_unlink(&f->directory, "move.stage", true);
        (void)platform_directory_child_unlink(
            &f->directory, "collision.stage", true);
        (void)platform_directory_child_unlink(
            &f->directory, "unknown.stage", true);
        for (unsigned i = 0; i < 900; i++) {
            char leaf[96];
            snprintf(leaf, sizeof(leaf),
                     "entry-%04u-abcdefghijklmnopqrstuvwxyz0123456789", i);
            (void)platform_directory_child_unlink(&f->directory, leaf, true);
        }
    }
    platform_directory_transaction_close(&f->directory);
    wchar_t blocked_cleanup[MAX_PATH];
    if (swprintf(blocked_cleanup, MAX_PATH, L"%ls\\blocked", f->root_wide) > 0)
        (void)RemoveDirectoryW(blocked_cleanup);
    wchar_t nested_cleanup[MAX_PATH];
    if (swprintf(nested_cleanup, MAX_PATH, L"%ls\\nested", f->root_wide) > 0)
        (void)RemoveDirectoryW(nested_cleanup);
    wchar_t move_target_cleanup[MAX_PATH];
    if (swprintf(move_target_cleanup, MAX_PATH, L"%ls\\move-target",
                 f->root_wide) > 0)
        (void)RemoveDirectoryW(move_target_cleanup);
    if (!platform_private_directory_remove_empty(f->root)) result = 1;
    if (result) {
        fprintf(stderr, "directory_transaction_acceptance detail: %s "
                        "winerr=%lu\n", f->detail,
                (unsigned long)GetLastError());
        return fail(f->phase);
    }
    puts("directory_transaction_acceptance: PASS");
    return 0;
}

/* Contender child mode: report the directory open and lock attempt via exit code. */
static int lock_contender_exit_code(const char *root)
{
    struct platform_directory_transaction child_directory;
    struct platform_directory_lock child_lock;
    platform_directory_transaction_init(&child_directory);
    platform_directory_lock_init(&child_lock);
    if (!platform_directory_transaction_open(&child_directory, root))
        return 4;
    enum platform_directory_result acquired =
        platform_directory_lock_acquire(&child_directory, "state.lock", false,
            PLATFORM_DIRECTORY_LOCK_EXCLUSIVE, &child_lock);
    platform_directory_lock_release(&child_lock);
    platform_directory_transaction_close(&child_directory);
    return acquired == PLATFORM_DIRECTORY_OK ? 0 : 10 + (int)acquired;
}

/* Compose the fixture's unique root_wide/root paths under the process temp directory. */
static bool fixture_compose_root_paths(struct directory_fixture *f)
{
    wchar_t temp[MAX_PATH];
    return GetTempPathW(MAX_PATH, temp) &&
           swprintf(f->root_wide, MAX_PATH, L"%lsz23-dtxn-%lu-%llu", temp,
                    (unsigned long)GetCurrentProcessId(),
                    (unsigned long long)GetTickCount64()) > 0 &&
           WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, f->root_wide, -1,
                               f->root, sizeof(f->root), NULL, NULL) > 0;
}

static bool fixture_directory_with_dacl(const wchar_t *wide, const wchar_t *sddl)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, &sd, NULL)) return false;
    SECURITY_ATTRIBUTES sa = {sizeof(sa), sd, FALSE};
    bool created = CreateDirectoryW(wide, &sa) != 0;
    LocalFree(sd);
    return created;
}

static bool fixture_public_parent_refused(const wchar_t *wide, const char *name)
{
    if (!fixture_directory_with_dacl(wide, L"D:P(A;;FA;;;WD)")) return false;
    struct platform_directory_path_pin pin = {0};
    bool refused = !platform_directory_path_pin_parent(name, &pin);
    platform_directory_path_pin_close(&pin);
    return RemoveDirectoryW(wide) && refused;
}

static bool move_is_blocked(const wchar_t *from, const wchar_t *to)
{
    if (MoveFileW(from, to)) {
        fprintf(stderr, "unexpectedly moved %ls\n", from);
        (void)MoveFileW(to, from);
        return false;
    }
    return GetLastError() == ERROR_SHARING_VIOLATION;
}

static bool fixture_pin_child_paths(const wchar_t *root)
{
    wchar_t sub[MAX_PATH], moved[MAX_PATH];
    char parent[MAX_PATH * 3];
    if (swprintf(sub, MAX_PATH, L"%ls\\profile", root) <= 0 ||
        swprintf(moved, MAX_PATH, L"%ls-moved", root) <= 0 ||
        !WideCharToMultiByte(CP_UTF8, 0, root, -1, parent, sizeof(parent), NULL, NULL))
        return false;
    struct platform_directory_path_pin pin = {0};
    struct platform_directory_transaction dir;
    platform_directory_transaction_init(&dir);
    bool ok = platform_directory_path_pin_parent(parent, &pin) &&
        platform_directory_path_pin_child(&pin, "profile", false, &dir) == PLATFORM_DIRECTORY_MISSING &&
        GetFileAttributesW(sub) == INVALID_FILE_ATTRIBUTES &&
        move_is_blocked(root, moved) &&
        platform_directory_path_pin_child(&pin, "profile", true, &dir) == PLATFORM_DIRECTORY_OK;
    platform_directory_transaction_close(&dir);
    if (ok)
        ok = move_is_blocked(sub, moved) &&
             platform_directory_path_pin_child(&pin, "profile", false, &dir) == PLATFORM_DIRECTORY_OK;
    platform_directory_transaction_close(&dir);
    platform_directory_path_pin_close(&pin);
    return ok && MoveFileW(sub, moved) && RemoveDirectoryW(moved);
}

static bool fixture_created_config(struct platform_directory_transaction *dir, bool write)
{
    struct platform_directory_child config;
    char bytes[4];
    platform_directory_child_init(&config);
    bool ok = write ? platform_directory_child_create(dir, "config", &config) &&
                      platform_directory_child_write_exact(&config, "keep", sizeof(bytes), 0)
                    : platform_directory_child_open(dir, "config", &config) &&
                      platform_directory_child_read_exact(&config, bytes, sizeof(bytes), 0) &&
                      !memcmp(bytes, "keep", sizeof(bytes));
    platform_directory_child_close(&config);
    return ok;
}

static bool fixture_child_creation_race(const char *parent)
{
    struct platform_directory_path_pin pin = {0};
    struct platform_directory_transaction child, other, root;
    platform_directory_transaction_init(&root);
    platform_directory_transaction_init(&other);
    platform_directory_transaction_init(&child);

    bool ok = platform_directory_path_pin_parent(parent, &pin) &&
        platform_directory_path_pin_child(&pin, "race", false, &child) == PLATFORM_DIRECTORY_MISSING &&
        platform_directory_transaction_open(&root, parent) &&
        platform_directory_transaction_create_child(&root, "race", &other) == PLATFORM_DIRECTORY_OK &&
        fixture_created_config(&other, true) &&
        platform_directory_path_pin_child(&pin, "race", true, &child) == PLATFORM_DIRECTORY_EXISTS &&
        child.native == UINTPTR_MAX && fixture_created_config(&other, false) &&
        platform_directory_transaction_empty_except(&other, "config");
    bool removed = platform_directory_child_unlink(&other, "config", false);
    platform_directory_transaction_close(&child);
    platform_directory_transaction_close(&other);
    removed = removed && platform_directory_transaction_open_child_namespace(&root, "race", false, &other) ==
                         PLATFORM_DIRECTORY_OK && platform_directory_transaction_remove_retained(&other, 0);
    platform_directory_transaction_close(&other);
    platform_directory_transaction_close(&root);
    platform_directory_path_pin_close(&pin);
    return removed && ok;
}
static bool fixture_default_parent(const wchar_t *home, const wchar_t *root)
{
    char parent[MAX_PATH * 3], leaf[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u];
    const wchar_t *base = wcsrchr(root, L'\\');
    if (!base || !WideCharToMultiByte(CP_UTF8, 0, home, -1, parent, sizeof(parent), NULL, NULL) ||
        !WideCharToMultiByte(CP_UTF8, 0, base + 1, -1, leaf, sizeof(leaf), NULL, NULL))
        return false;
    struct platform_directory_path_pin pin = {0};
    struct platform_directory_transaction child;
    platform_directory_transaction_init(&child);
    bool ok = platform_directory_path_pin_parent(parent, &pin) &&
              platform_directory_path_pin_child(&pin, leaf, false, &child) == PLATFORM_DIRECTORY_OK;
    platform_directory_transaction_close(&child);
    platform_directory_path_pin_close(&pin);
    return ok;
}
static bool fixture_grant_world(wchar_t *path, DWORD rights)
{
    BYTE world[SECURITY_MAX_SID_SIZE];
    DWORD size = sizeof(world);
    PACL old = NULL, updated = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!CreateWellKnownSid(WinWorldSid, NULL, world, &size) ||
        GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
            NULL, NULL, &old, NULL, &sd) != ERROR_SUCCESS) return false;
    EXPLICIT_ACCESSW access = {0};
    access.grfAccessPermissions = rights;
    access.grfAccessMode = GRANT_ACCESS;
    BuildTrusteeWithSidW(&access.Trustee, world);
    bool ok = SetEntriesInAclW(1, &access, old, &updated) == ERROR_SUCCESS &&
        SetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              NULL, NULL, updated, NULL) == ERROR_SUCCESS;
    if (updated) LocalFree(updated);
    LocalFree(sd);
    return ok;
}

static bool fixture_ancestor_delete_refused(wchar_t *root)
{
    wchar_t parent[MAX_PATH], missing[MAX_PATH];
    char utf8[MAX_PATH * 3];
    if (swprintf(parent, MAX_PATH, L"%ls\\parent", root) <= 0 ||
        swprintf(missing, MAX_PATH, L"%ls\\missing", parent) <= 0 ||
        !WideCharToMultiByte(CP_UTF8, 0, parent, -1, utf8, sizeof(utf8), NULL, NULL) ||
        !platform_private_directory_create(utf8)) return false;
    struct platform_directory_path_pin pin = {0};
    bool ok = platform_directory_path_pin_parent(utf8, &pin);
    platform_directory_path_pin_close(&pin);
    ok = ok && fixture_grant_world(root, FILE_DELETE_CHILD) &&
         !platform_directory_path_pin_parent(utf8, &pin) &&
         GetFileAttributesW(missing) == INVALID_FILE_ATTRIBUTES &&
         GetLastError() == ERROR_FILE_NOT_FOUND;
    platform_directory_path_pin_close(&pin);
    return RemoveDirectoryW(parent) && ok;
}
static bool fixture_pin_refusals(const wchar_t *root, const wchar_t *home)
{
    wchar_t entry[MAX_PATH] = {0};
    char name[MAX_PATH * 3];
    bool ok =
        swprintf(entry, MAX_PATH, L"%ls\\fixture", root) > 0 &&
        WideCharToMultiByte(CP_UTF8, 0, entry, -1, name, sizeof(name), NULL, NULL) &&
        fixture_public_parent_refused(entry, name) &&
        CreateDirectoryW(entry, NULL) && fixture_make_junction(entry, home);
    struct platform_directory_path_pin pin = {0};
    if (ok) ok = !platform_directory_path_pin_parent(name, &pin);
    platform_directory_path_pin_close(&pin);
    if (entry[0]) RemoveDirectoryW(entry);
    return ok;
}

static bool bootstrap_utf8(const wchar_t *wide, char utf8[MAX_PATH * 3])
{
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, -1,
                               utf8, MAX_PATH * 3, NULL, NULL) > 0;
}

static bool bootstrap_result(const char *parent, const char *leaf, bool create,
    enum platform_directory_result expected, struct platform_directory_identity *identity)
{
    struct platform_directory_transaction child;
    platform_directory_transaction_init(&child);
    enum platform_directory_result actual =
        platform_directory_transaction_bootstrap_child(parent, leaf, create, &child);
    bool ok = actual == expected && (expected == PLATFORM_DIRECTORY_OK
        ? platform_directory_transaction_identity(&child, identity)
        : child.native == UINTPTR_MAX);
    platform_directory_transaction_close(&child);
    if (!ok)
        fprintf(stderr, "bootstrap %s (create=%d): expected %d, got %d\n",
                leaf, create, expected, actual);
    return ok;
}

static bool bootstrap_refused(const char *parent, const char *leaf)
{
    bool read = bootstrap_result(parent, leaf, false, PLATFORM_DIRECTORY_REFUSED, NULL);
    return bootstrap_result(parent, leaf, true, PLATFORM_DIRECTORY_REFUSED, NULL) && read;
}

static PSECURITY_DESCRIPTOR bootstrap_dacl(wchar_t *path, PACL *dacl)
{
    PSECURITY_DESCRIPTOR descriptor = NULL;
    if (GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        NULL, NULL, dacl, NULL, &descriptor) != ERROR_SUCCESS) return NULL;
    return descriptor;
}

static bool bootstrap_same_dacl(const ACL *before, const ACL *after)
{
    return before && after && before->AclSize == after->AclSize &&
        !memcmp(before, after, before->AclSize);
}

static bool bootstrap_same_identity(const struct platform_directory_identity *a,
                                    const struct platform_directory_identity *b)
{
    return a->volume == b->volume && a->file_low == b->file_low && a->file_high == b->file_high;
}

static bool bootstrap_positive_child(const char *parent, const wchar_t *path)
{
    struct platform_directory_identity first, again, reopened;
    char utf8[MAX_PATH * 3];
    uintptr_t private_handle;
    bool planned = bootstrap_result(parent, "child", false, PLATFORM_DIRECTORY_MISSING, NULL) &&
        GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND;
    bool created = bootstrap_result(parent, "child", true, PLATFORM_DIRECTORY_OK, &first);
    if (!created || !bootstrap_utf8(path, utf8) ||
        !platform_private_directory_open_validated(utf8, &private_handle)) return false;
    platform_private_directory_close(private_handle);
    return planned && bootstrap_result(parent, "child", true, PLATFORM_DIRECTORY_OK, &again) &&
        bootstrap_result(parent, "child", false, PLATFORM_DIRECTORY_OK, &reopened) &&
        bootstrap_same_identity(&first, &again) && bootstrap_same_identity(&first, &reopened) &&
        bootstrap_refused(parent, "CHILD");
}

static HANDLE bootstrap_block_parent_flush(const wchar_t *path)
{
    /* Deny the temporary write handle used to flush the parent. */
    return CreateFileW(path, FILE_LIST_DIRECTORY, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
}

static bool bootstrap_flush_failure(const char *parent, const wchar_t *path)
{
    HANDLE blocker = bootstrap_block_parent_flush(path);
    if (blocker == INVALID_HANDLE_VALUE) return false;
    struct platform_directory_identity before, after;
    bool ok = bootstrap_result(parent, "child", false, PLATFORM_DIRECTORY_OK, &before) &&
        bootstrap_result(parent, "child", true, PLATFORM_DIRECTORY_IO, NULL);
    CloseHandle(blocker);
    return ok && bootstrap_result(parent, "child", false, PLATFORM_DIRECTORY_OK, &after) &&
        bootstrap_same_identity(&before, &after);
}

static bool bootstrap_fresh_flush_failure(const char *parent, const wchar_t *parent_path)
{
    const char *leaf = "fresh";
    wchar_t path[MAX_PATH];
    char utf8[MAX_PATH * 3];
    if (swprintf(path, MAX_PATH, L"%ls\\fresh", parent_path) <= 0 || !bootstrap_utf8(path, utf8))
        return false;
    HANDLE blocker = bootstrap_block_parent_flush(parent_path);
    if (blocker == INVALID_HANDLE_VALUE) return false;
    bool io = bootstrap_result(parent, leaf, false, PLATFORM_DIRECTORY_MISSING, NULL) &&
        bootstrap_result(parent, leaf, true, PLATFORM_DIRECTORY_IO, NULL);
    bool closed = CloseHandle(blocker);

    uintptr_t private_handle;
    bool retained = platform_private_directory_open_validated(utf8, &private_handle);
    if (retained) platform_private_directory_close(private_handle);
    bool removed = RemoveDirectoryW(path);
    return io && closed && retained && removed;
}

static bool bootstrap_positive(const wchar_t *root)
{
    wchar_t parent[MAX_PATH], path[MAX_PATH];
    char utf8[MAX_PATH * 3];
    if (swprintf(parent, MAX_PATH, L"%ls\\bootstrap", root) <= 0 ||
        swprintf(path, MAX_PATH, L"%ls\\child", parent) <= 0 || !bootstrap_utf8(parent, utf8) ||
        !platform_private_directory_create(utf8)) return false;
    PACL before = NULL, after = NULL;
    PSECURITY_DESCRIPTOR initial = fixture_grant_world(parent, FILE_GENERIC_READ)
        ? bootstrap_dacl(parent, &before) : NULL;
    bool ok = initial && bootstrap_positive_child(utf8, path) && bootstrap_flush_failure(utf8, parent);
    bool fresh = bootstrap_fresh_flush_failure(utf8, parent);
    PSECURITY_DESCRIPTOR final = bootstrap_dacl(parent, &after);
    ok = bootstrap_same_dacl(before, after) && ok && fresh;
    if (initial) LocalFree(initial);
    if (final) LocalFree(final);
    if (!RemoveDirectoryW(path) && GetLastError() != ERROR_FILE_NOT_FOUND) ok = false;
    return RemoveDirectoryW(parent) && ok;
}

static bool bootstrap_unsafe_acl(const wchar_t *root, const char *parent)
{
    wchar_t path[MAX_PATH];
    char utf8[MAX_PATH * 3];
    if (swprintf(path, MAX_PATH, L"%ls\\broad", root) <= 0 || !bootstrap_utf8(path, utf8) ||
        !fixture_directory_with_dacl(path, L"D:P(A;;FA;;;WD)")) return false;
    bool child = bootstrap_refused(parent, "broad");
    bool unsafe = bootstrap_refused(utf8, "unexpected");
    return RemoveDirectoryW(path) && child && unsafe;
}

static bool bootstrap_regular_file(const wchar_t *root, const char *parent)
{
    wchar_t path[MAX_PATH];
    if (swprintf(path, MAX_PATH, L"%ls\\regular", root) <= 0) return false;
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return false;
    CloseHandle(file);
    bool ok = bootstrap_refused(parent, "regular");
    return DeleteFileW(path) && ok;
}

static bool bootstrap_junction(const wchar_t *root, const char *parent)
{
    wchar_t path[MAX_PATH], nested[MAX_PATH];
    char utf8[MAX_PATH * 3], intermediate[MAX_PATH * 3];
    if (swprintf(path, MAX_PATH, L"%ls\\junction", root) <= 0 ||
        swprintf(nested, MAX_PATH, L"%ls\\real", path) <= 0 ||
        !bootstrap_utf8(path, utf8) || !bootstrap_utf8(nested, intermediate) ||
        !CreateDirectoryW(path, NULL)) return false;
    bool ok = fixture_make_junction(path, root);
    if (ok) ok = bootstrap_refused(parent, "junction") && bootstrap_refused(utf8, "real") &&
        bootstrap_refused(intermediate, "unexpected");
    return RemoveDirectoryW(path) && ok;
}

static bool bootstrap_bad_parent(const wchar_t *root, const wchar_t *leaf)
{
    wchar_t path[MAX_PATH];
    char utf8[MAX_PATH * 3];
    return swprintf(path, MAX_PATH, L"%ls\\%ls", root, leaf) > 0 &&
        bootstrap_utf8(path, utf8) && bootstrap_refused(utf8, "unexpected");
}

static bool bootstrap_junction_control(const wchar_t *root, const char *parent)
{
    wchar_t real[MAX_PATH];
    char real_utf8[MAX_PATH * 3];
    if (swprintf(real, MAX_PATH, L"%ls\\real", root) <= 0 || !bootstrap_utf8(real, real_utf8) ||
        !platform_private_directory_create(real_utf8)) return false;
    struct platform_directory_identity identity;
    bool direct = bootstrap_result(parent, "real", false, PLATFORM_DIRECTORY_OK, &identity) &&
        bootstrap_result(real_utf8, "unexpected", false, PLATFORM_DIRECTORY_MISSING, NULL);
    bool junction = bootstrap_junction(root, parent);
    return RemoveDirectoryW(real) && direct && junction;
}

static bool fixture_bootstrap(const wchar_t *root, const char *parent)
{
    DWORD before, after;
    if (!GetProcessHandleCount(GetCurrentProcess(), &before)) return false;
    bool positive = bootstrap_positive(root);
    bool acl = bootstrap_unsafe_acl(root, parent);
    bool file = bootstrap_regular_file(root, parent);
    bool junction = bootstrap_junction_control(root, parent);
    bool missing = bootstrap_bad_parent(root, L"missing");
    bool alias = bootstrap_bad_parent(root, L".");
    bool clean = GetProcessHandleCount(GetCurrentProcess(), &after) && before == after;
    printf("directory bootstrap: create/reuse=%d unsafe-acl=%d regular-file=%d junction=%d "
           "missing-parent=%d alias=%d cleanup/handles=%d\n", positive, acl, file, junction, missing, alias, clean);
    return positive && acl && file && junction && missing && alias && clean;
}

static bool fixture_path_pins(struct directory_fixture *f)
{
    f->phase = "qualified parent and retained path pins";
    wchar_t home[MAX_PATH], root[MAX_PATH];
    char name[MAX_PATH * 3];
    DWORD count = GetEnvironmentVariableW(L"USERPROFILE", home, MAX_PATH);
    if (!count || count >= MAX_PATH ||
        swprintf(root, MAX_PATH, L"%ls\\z23-path-pin-%lu-%llu", home,
                 (unsigned long)GetCurrentProcessId(), (unsigned long long)GetTickCount64()) <= 0 ||
        !WideCharToMultiByte(CP_UTF8, 0, root, -1, name, sizeof(name), NULL, NULL) ||
        !platform_private_directory_create(name)) return false;
    bool ok = fixture_child_creation_race(name) &&
        fixture_default_parent(home, root) && fixture_pin_child_paths(root) &&
        fixture_pin_refusals(root, home) && fixture_bootstrap(root, name) &&
        fixture_ancestor_delete_refused(root);
    return RemoveDirectoryW(root) && ok;
}

int main(int argc, char **argv)
{
    if (!invalid_arguments() || !null_outputs()) return fail("invalid arguments");
    if (argc == 3 && strcmp(argv[1], "--lock-child") == 0)
        return lock_contender_exit_code(argv[2]);
    struct directory_fixture storage = { 0 };
    struct directory_fixture *f = &storage;
    if (!fixture_compose_root_paths(f))
        return fail("private root create");
    if (!platform_private_directory_create(f->root)) {
        fputs("directory_transaction_acceptance: REFUSE: runtime cannot prove "
              "native SID/DACL semantics\n", stderr);
        return 77;
    }

    int result = 1;
    f->phase = "open";
    f->detail = "";
    platform_directory_transaction_init(&f->directory);
    platform_directory_transaction_init(&f->move_destination);
    platform_directory_child_init(&f->stage);
    platform_directory_child_init(&f->opened);
    platform_directory_child_init(&f->occupied);
    platform_directory_child_init(&f->replacement);
    platform_directory_child_init(&f->moved);
    platform_directory_child_init(&f->move_probe);
    platform_directory_child_init(&f->collision_source);
    platform_directory_child_init(&f->collision_destination);
    platform_directory_child_init(&f->unknown_move);
    if (!platform_directory_transaction_open(&f->directory, f->root))
        goto cleanup;

    static bool (*const phases[])(struct directory_fixture *) = {
        fixture_empty_except,
        fixture_empty_except_directory,
        fixture_retained_scan,
        fixture_path_pins,
        fixture_exact_io,
        fixture_nested,
        fixture_locking,
        fixture_publish_read,
        fixture_concurrent_io,
        fixture_replace,
        fixture_move_setup,
        fixture_move_verify,
        fixture_collision,
        fixture_durability,
        fixture_move_cleanup,
        fixture_listing,
        fixture_invalid_leaf,
        fixture_reparse,
        fixture_non_file,
        fixture_many,
        fixture_flush,
    };
    for (size_t i = 0; i < sizeof(phases) / sizeof(phases[0]); ++i)
        if (!phases[i](f))
            goto cleanup;
    result = 0;

cleanup:
    return fixture_cleanup(f, result);
}
#else
#include <stdlib.h>
#include <unistd.h>

static bool native_io_bounds(void)
{
    struct platform_directory_child child;
    platform_directory_child_init(&child);
    char byte = 'x';
    errno = 0;
    if (platform_directory_child_read(NULL, &byte, 1, 0) != -1 || errno != EINVAL)
        return false;
    errno = 0;
    if (platform_directory_child_write(&child, NULL, 1, 0) || errno != EINVAL)
        return false;
    errno = 0;
    if (platform_directory_child_read(&child, &byte, 1, UINT64_MAX) != -1 || errno != EINVAL)
        return false;
    errno = 0;
    return !platform_directory_child_truncate(NULL, 0) && errno == EINVAL;
}

static bool native_retained_io(struct platform_directory_transaction *dir,
                               struct platform_directory_child *child)
{
    char byte = 0;
    return platform_directory_child_create(dir, "leaf", child) &&
        platform_directory_child_write(child, "x", 1, 0) &&
        platform_directory_child_read(child, &byte, 1, 0) == 1 && byte == 'x' &&
        platform_directory_child_truncate(child, 0) &&
        platform_directory_child_flush(child) && platform_directory_transaction_flush(dir);
}

static bool native_round_trip(void)
{
    const char *temporary = getenv("TMPDIR");
    if (!temporary || !temporary[0]) temporary = ".";
    char root[4096];
    int n = snprintf(root, sizeof(root), "%s/z23-s412-XXXXXX", temporary);
    if (n < 0 || (size_t)n >= sizeof(root) || !mkdtemp(root)) return false;
    struct platform_directory_transaction dir;
    struct platform_directory_child child;
    platform_directory_transaction_init(&dir);
    platform_directory_child_init(&child);
    bool ok = platform_directory_transaction_open(&dir, root) &&
              native_retained_io(&dir, &child);
    platform_directory_child_close(&child);
    if (!platform_directory_child_unlink(&dir, "leaf", true)) ok = false;
    platform_directory_transaction_close(&dir);
    if (rmdir(root)) ok = false;
    return ok;
}

static bool native_destination_capacity(void)
{
    char parent[4096], resolved[4096];
    if (!platform_private_destination_resolve("leaf", resolved, sizeof(resolved),
                                              parent, sizeof(parent))) return false;
    size_t length = strlen(resolved);
    if (!platform_private_destination_resolve("leaf", resolved, length + 1,
                                              parent, sizeof(parent))) return false;
    if (platform_private_destination_resolve("leaf", resolved, length,
                                             parent, sizeof(parent))) return false;
    if (resolved[length - 1] != '\0') return false;
    errno = 0;
    return !platform_directory_transaction_open(NULL, "leaf") && errno == EINVAL;
}

int main(void)
{
    int failures = !invalid_arguments() + !null_outputs();
    failures += !native_io_bounds();
    failures += !native_round_trip();
    failures += !native_destination_capacity();
    printf("directory_transaction/private_destination: %d failures\n", failures);
    return failures != 0;
}
#endif
