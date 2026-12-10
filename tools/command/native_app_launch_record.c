/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: the launcher's pid record, <state_dir>/<id>.pid. It is the one
 * application write `z23 app open` makes, so it follows the ActiveRecord
 * save lifecycle (validate -> before_save -> durable write -> after_save):
 * an exclusive owner-private sibling is flushed and atomically published
 * over the record. A record names pid, kernel
 * start time and executable; a reader trusts it only when all three still
 * match a live process, which defeats pid reuse. */

#include "command/native_app_launch.h"

#include "models/activerecord.h"
#include "platform/file_sync.h"
#include "util/log_macros.h"
#include "util/write_all.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include "platform/directory_compat.h"
#include "platform/directory_transaction.h"
#include "platform/private_directory.h"
#include "platform/windows_path.h"
#include <stdatomic.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define APP_RECORD_SCHEMA "zcl.app_pid.v1"
#define APP_RECORD_MAX 2048u
#define APP_RECORD_ID_CHARS "abcdefghijklmnopqrstuvwxyz0123456789-"

struct ar_callbacks *db_app_launch_record_callbacks(void);
DEFINE_MODEL_CALLBACKS(app_launch_record)

static bool app_record_text_ok(const char *s)
{
    for (; *s; s++)
        if ((unsigned char)*s < 0x20 || *s == 0x7f)
            return false;
    return true;
}

#if defined(_WIN32)
static bool app_record_drive_prefix(const char *path)
{
    return path[0] && strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", path[0]) &&
           path[1] == ':' && zcl_windows_path_separator(path[2]);
}

static bool app_windows_dot_component(const char *part, bool reject_single_dot)
{
    while (*part) {
        size_t n = strcspn(part, "/\\");
        if ((n == 2 && memcmp(part, "..", 2) == 0) ||
            (reject_single_dot && n == 1 && part[0] == '.'))
            return true;
        part += n;
        if (*part)
            part++;
    }
    return false;
}
#endif

static bool app_record_validate(const struct app_launch_record *rec,
                                struct ar_errors *errors)
{
    ar_errors_clear(errors);
#if defined(_WIN32)
    validates_custom(errors, memchr(rec->id, '\0', sizeof(rec->id)), "id",
                     "must be NUL-terminated");
    validates_custom(errors, memchr(rec->executable, '\0', sizeof(rec->executable)),
                     "executable", "must be NUL-terminated");
    if (ar_errors_any(errors))
        return false;
#endif
    validates_custom(errors, rec->id[0] && strlen(rec->id) <= APP_LAUNCH_ID_MAX,
                     "id", "Use an app name between 1 and 32 bytes long.");
    validates_custom(errors, strspn(rec->id, APP_RECORD_ID_CHARS) == strlen(rec->id),
                     "id", "Use only lowercase letters (a-z), digits (0-9), and hyphens (-).");
    validates_custom(errors, rec->pid > 1 && rec->pid <= INT32_MAX,
                     "pid", "must be a process id");
    validates_custom(errors, rec->start_time > 0, "start_time",
                     "must be the kernel start time");
#if defined(_WIN32)
    validates_custom(errors, app_record_drive_prefix(rec->executable) &&
                     !app_windows_dot_component(rec->executable + 3, false), "executable",
                     "Use a drive-absolute path without parent traversal.");
#else
    validates_custom(errors, rec->executable[0] == '/', "executable",
                     "Use an absolute path starting with / to identify the app executable.");
#endif
    validates_custom(errors, app_record_text_ok(rec->executable), "executable",
                     "Use an executable path without control characters, such as tabs or newlines.");
    return !ar_errors_any(errors);
}

static bool app_record_id_ok(const char *id)
{
    if (!id)
        return false;
    size_t length = strspn(id, APP_RECORD_ID_CHARS);
    return length > 0 && length <= APP_LAUNCH_ID_MAX && id[length] == '\0';
}

static int app_record_format(char text[APP_RECORD_MAX],
                             const struct app_launch_record *rec)
{
    int n = snprintf(text, APP_RECORD_MAX,
                     APP_RECORD_SCHEMA "\npid=%ld\nstart_time=%llu\n"
                     "executable=%s\n", rec->pid,
                     (unsigned long long)rec->start_time, rec->executable);
    if (n <= 0 || (size_t)n >= APP_RECORD_MAX)
        return -1;
    if (rec->confined_proof) {
        size_t remaining = APP_RECORD_MAX - (size_t)n;
        int proof = snprintf(text + n, remaining, "proof=confirmed\n");
        if (proof < 0 || (size_t)proof >= remaining)
            return -1;
        n += proof;
    }
    return n;
}

static bool app_record_parse(struct app_launch_record *rec, char *text);

/* The public functions are defined once, at the end of this file; the
 * per-platform bodies are static helpers. */
#if defined(_WIN32)

static bool app_windows_state_path(const char *state_dir, char path[APP_LAUNCH_PATH_MAX])
{
    if (!state_dir || !app_record_drive_prefix(state_dir) || !app_record_text_ok(state_dir) ||
        app_windows_dot_component(state_dir + 3, true)) {
        errno = EINVAL;
        return false;
    }
    size_t length = strlen(state_dir);
    if (length >= APP_LAUNCH_PATH_MAX) {
        errno = ENAMETOOLONG;
        return false;
    }
    memcpy(path, state_dir, length + 1);
    while (length > 3 && zcl_windows_path_separator(path[length - 1]))
        path[--length] = '\0';
    return true;
}

static bool app_windows_plain_directory(DWORD attributes)
{
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ==
               FILE_ATTRIBUTE_DIRECTORY;
}

static HANDLE app_windows_pin_component(const char *path, bool create)
{
    wchar_t wide[32768];
    if (!platform_windows_wide_path(path, wide)) {
        errno = EINVAL;
        return INVALID_HANDLE_VALUE;
    }
    DWORD attributes = GetFileAttributesW(wide);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        DWORD error = GetLastError();
        errno = error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND
                    ? ENOENT : EACCES;
        if (!create || errno != ENOENT || !platform_private_directory_ensure(path))
            return INVALID_HANDLE_VALUE;
        attributes = GetFileAttributesW(wide);
    }
    if (!app_windows_plain_directory(attributes)) {
        errno = EACCES;
        return INVALID_HANDLE_VALUE;
    }
    HANDLE handle = CreateFileW(wide, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    BY_HANDLE_FILE_INFORMATION info;
    if (handle != INVALID_HANDLE_VALUE) {
        if (GetFileInformationByHandle(handle, &info) &&
            app_windows_plain_directory(info.dwFileAttributes))
            return handle;
        CloseHandle(handle);
    }
    errno = EACCES;
    return INVALID_HANDLE_VALUE;
}

/* Keep each checked prefix open without write or delete sharing until the
 * final directory is verified. Child operations then use the retained private
 * directory as their namespace root. */
static bool app_windows_pin_chain(char *path, bool create, HANDLE *pins, size_t *count)
{
    char first = path[3];
    path[3] = '\0';
    HANDLE root = app_windows_pin_component(path, false);
    path[3] = first;
    if (root == INVALID_HANDLE_VALUE)
        return false;
    pins[(*count)++] = root;
    for (char *p = path + 3; *p; p++) {
        if (zcl_windows_path_separator(*p))
            continue;
        p += strcspn(p, "/\\") - 1;
        char next = p[1];
        p[1] = '\0';
        HANDLE handle = app_windows_pin_component(path, create);
        p[1] = next;
        if (handle == INVALID_HANDLE_VALUE)
            return false;
        pins[(*count)++] = handle;
    }
    return true;
}

static bool app_windows_same_directory(HANDLE pinned, HANDLE directory)
{
    BY_HANDLE_FILE_INFORMATION prefix, opened;
    return GetFileInformationByHandle(pinned, &prefix) &&
           GetFileInformationByHandle(directory, &opened) &&
           app_windows_plain_directory(opened.dwFileAttributes) &&
           prefix.dwVolumeSerialNumber == opened.dwVolumeSerialNumber &&
           prefix.nFileIndexHigh == opened.nFileIndexHigh &&
           prefix.nFileIndexLow == opened.nFileIndexLow;
}

static bool app_windows_verified_path(const char *path, HANDLE pinned, HANDLE directory)
{
    char canonical[APP_LAUNCH_PATH_MAX];
    wchar_t expected[32768], actual[APP_LAUNCH_PATH_MAX + 4];
    if (!app_windows_same_directory(pinned, directory) ||
        !platform_directory_canonical_real(path, canonical, sizeof(canonical)) ||
        !platform_windows_wide_path(canonical, expected))
        return false;
    DWORD count = GetFinalPathNameByHandleW(directory, actual,
        sizeof(actual) / sizeof(*actual), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    return count > 0 && count < sizeof(actual) / sizeof(*actual) &&
           wcscmp(actual, expected) == 0;
}

static bool app_windows_open_state(const char *state_dir, bool create,
                                   struct platform_directory_transaction *directory)
{
    char path[APP_LAUNCH_PATH_MAX];
    if (!app_windows_state_path(state_dir, path))
        return false;
    /* One root plus at most one handle per component/separator pair. */
    HANDLE pins[APP_LAUNCH_PATH_MAX / 2 + 1];
    size_t count = 0;
    bool walked = app_windows_pin_chain(path, create, pins, &count);
    bool ok = walked && platform_directory_transaction_open(directory, path) &&
              app_windows_verified_path(path, pins[count - 1], (HANDLE)directory->native);
    int error = walked ? EACCES : errno;
    while (count)
        CloseHandle(pins[--count]);
    if (!ok) {
        platform_directory_transaction_close(directory);
        errno = error;
    }
    return ok;
}

static bool app_os_state_dir_ready(const char *state_dir)
{
    struct platform_directory_transaction directory;
    platform_directory_transaction_init(&directory);
    bool ok = app_windows_open_state(state_dir, true, &directory);
    platform_directory_transaction_close(&directory);
    return ok;
}

static bool app_windows_record_leaf(const char *id, char leaf[APP_LAUNCH_ID_MAX + 5])
{
    if (!app_record_id_ok(id)) {
        errno = EINVAL;
        return false;
    }
    int n = snprintf(leaf, APP_LAUNCH_ID_MAX + 5, "%s.pid", id);
    return n > 0 && (size_t)n < APP_LAUNCH_ID_MAX + 5;
}

static bool app_windows_publish_record(struct platform_directory_transaction *directory,
                                       const char *temporary, const char *leaf,
                                       const char *text, size_t length)
{
    struct platform_directory_child staged;
    platform_directory_child_init(&staged);
    if (!platform_directory_child_create(directory, temporary, &staged))
        return false;
    enum platform_directory_result result = PLATFORM_DIRECTORY_IO;
    /* As with private-file replacement, NTFS renames the retained source.
     * FileRenameInformationEx with RootDirectory and one leaf replaces the
     * destination entry itself, including a reparse entry, without opening
     * its target. An entry that blocks the rename leaves the stage to retire. */
    if (platform_directory_child_write(&staged, text, length, 0))
        result = platform_directory_child_move_between(directory, &staged, directory,
                                                        leaf, false);
    /* OUTCOME_UNKNOWN means the rename committed before the durability check. */
    if (result != PLATFORM_DIRECTORY_OK && result != PLATFORM_DIRECTORY_OUTCOME_UNKNOWN &&
        !platform_directory_child_remove_retained(directory, &staged))
        LOG_ERROR("app-launch", "could not retire staged pid record %s", temporary);
    platform_directory_child_close(&staged);
    if (result != PLATFORM_DIRECTORY_OK)
        errno = result == PLATFORM_DIRECTORY_REFUSED ? EACCES : EIO;
    return result == PLATFORM_DIRECTORY_OK;
}

static bool app_record_write(const char *state_dir,
                             const struct app_launch_record *rec)
{
    static atomic_uint sequence;
    char text[APP_RECORD_MAX];
    char leaf[APP_LAUNCH_ID_MAX + 5], temporary[96];
    if (!app_windows_record_leaf(rec->id, leaf))
        return false;
    int length = app_record_format(text, rec);
    unsigned serial = atomic_fetch_add_explicit(&sequence, 1, memory_order_relaxed);
    int n = snprintf(temporary, sizeof(temporary), "%s.tmp.%lu.%u", leaf,
                     (unsigned long)GetCurrentProcessId(), serial);
    if (length < 0 || n <= 0 || (size_t)n >= sizeof(temporary)) {
        errno = EINVAL;
        return false;
    }

    struct platform_directory_transaction directory;
    platform_directory_transaction_init(&directory);
    errno = 0;
    bool ok = app_windows_open_state(state_dir, false, &directory) &&
              app_windows_publish_record(&directory, temporary, leaf, text, (size_t)length);
    platform_directory_transaction_close(&directory);
    if (!ok) {
        int error = errno ? errno : EIO;
        LOG_ERROR("app-launch", "pid record %s/%s not written: %s", state_dir, leaf, strerror(error));
        errno = error;
    }
    return ok;
}

static bool app_os_record_load(const char *state_dir, const char *id,
                               struct app_launch_record *rec)
{
    memset(rec, 0, sizeof(*rec));
    char leaf[APP_LAUNCH_ID_MAX + 5], text[APP_RECORD_MAX];
    struct platform_directory_transaction directory;
    struct platform_directory_child file;
    platform_directory_transaction_init(&directory);
    platform_directory_child_init(&file);
    if (!app_windows_record_leaf(id, leaf) ||
        !app_windows_open_state(state_dir, false, &directory))
        return false;
    int64_t n = -1;
    if (platform_directory_child_open(&directory, leaf, &file)) {
        n = platform_directory_child_read(&file, text, sizeof(text), 0);
        platform_directory_child_close(&file);
    }
    platform_directory_transaction_close(&directory);
    if (n <= 0 || (size_t)n >= sizeof(text) || memchr(text, '\0', (size_t)n))
        return false;
    text[n] = '\0';
    struct app_launch_record parsed = {0};
    memcpy(parsed.id, id, strlen(id) + 1);
    if (!app_record_parse(&parsed, text))
        return false;
    *rec = parsed;
    return true;
}

static bool app_os_record_remove(const char *state_dir, const char *id)
{
    char leaf[APP_LAUNCH_ID_MAX + 5];
    struct platform_directory_transaction directory;
    platform_directory_transaction_init(&directory);
    if (!app_windows_record_leaf(id, leaf))
        return false;
    if (!app_windows_open_state(state_dir, false, &directory))
        return errno == ENOENT;
    bool ok = platform_directory_child_unlink(&directory, leaf, true);
    platform_directory_transaction_close(&directory);
    return ok;
}

#else

static bool app_record_path(char *out, size_t cap, const char *state_dir,
                            const char *id, const char *suffix)
{
    int n = snprintf(out, cap, "%s/%s%s", state_dir, id, suffix);
    return n > 0 && (size_t)n < cap;
}

static bool app_os_state_dir_ready(const char *state_dir)
{
    char path[APP_LAUNCH_PATH_MAX];
    size_t len = strlen(state_dir);
    if (state_dir[0] != '/' || len >= sizeof(path)) {
        errno = EINVAL;
        return false;
    }
    memcpy(path, state_dir, len + 1);
    for (char *p = path + 1;; p++) {
        if (*p != '/' && *p != '\0')
            continue;
        char saved = *p;
        *p = '\0';
        if (mkdir(path, 0700) != 0 && errno != EEXIST)
            return false;
        *p = saved;
        if (saved == '\0')
            break;
    }
    struct stat st;
    return stat(state_dir, &st) == 0 && S_ISDIR(st.st_mode) &&
           st.st_uid == getuid();
}

static bool app_dir_sync(const char *dir)
{
    int fd = open(dir, O_RDONLY | O_CLOEXEC | O_DIRECTORY);
    if (fd < 0)
        return false;
    bool ok = platform_file_sync(fd) == 0;
    (void)close(fd);
    return ok;
}

/* Private sibling -> fsync -> rename -> directory fsync. */
static bool app_record_write(const char *state_dir,
                             const struct app_launch_record *rec)
{
    char text[APP_RECORD_MAX], tmp[APP_LAUNCH_PATH_MAX], dst[APP_LAUNCH_PATH_MAX];
    char suffix[48];
    int n = app_record_format(text, rec);
    int suffix_length = snprintf(suffix, sizeof(suffix), ".pid.tmp.%ld", (long)getpid());
    if (n < 0 || suffix_length <= 0 || (size_t)suffix_length >= sizeof(suffix) ||
        !app_record_path(tmp, sizeof(tmp), state_dir, rec->id, suffix) ||
        !app_record_path(dst, sizeof(dst), state_dir, rec->id, ".pid"))
        return false;
    (void)unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                  0600);
    if (fd < 0)
        return false;
    bool ok = zcl_write_all(fd, text, (size_t)n) && platform_file_sync(fd) == 0;
    ok = close(fd) == 0 && ok;
    ok = ok && rename(tmp, dst) == 0;
    if (!ok) {
        LOG_ERROR("app-launch", "pid record %s not written: %s", dst,
                  strerror(errno));
        (void)unlink(tmp);
        return false;
    }
    if (!app_dir_sync(state_dir)) {
        LOG_ERROR("app-launch", "pid record %s: directory fsync failed: %s",
                  dst, strerror(errno));
        return false;
    }
    return true;
}

static bool app_os_record_remove(const char *state_dir, const char *id)
{
    char path[APP_LAUNCH_PATH_MAX];
    if (!app_record_id_ok(id) || !app_record_path(path, sizeof(path), state_dir, id, ".pid")) {
        errno = EINVAL;
        return false;
    }
    return unlink(path) == 0 || errno == ENOENT;
}

#endif /* !_WIN32 */

static bool app_record_decimal(const char *text, uint64_t max, uint64_t *value)
{
    size_t digits = strspn(text, "0123456789");
    if (!digits || text[digits] != '\0')
        return false;
    char *end = NULL;
    errno = 0;
    unsigned long long parsed = strtoull(text, &end, 10);
    if (errno || end != text + digits || parsed == 0 || parsed > max)
        return false;
    *value = (uint64_t)parsed;
    return true;
}

static bool app_record_field(struct app_launch_record *rec, const char *line)
{
    uint64_t value;
    if (strncmp(line, "pid=", 4) == 0) {
        if (!app_record_decimal(line + 4, INT32_MAX, &value))
            return false;
        rec->pid = (long)value;
        return true;
    }
    if (strncmp(line, "start_time=", 11) == 0) {
        return app_record_decimal(line + 11, UINT64_MAX, &rec->start_time);
    }
    if (strncmp(line, "executable=", 11) == 0) {
        size_t len = strlen(line + 11);
        if (len >= sizeof(rec->executable))
            return false;
        memcpy(rec->executable, line + 11, len + 1);
        return true;
    }
    if (strcmp(line, "proof=confirmed") == 0) {
        rec->confined_proof = true;
        return true;
    }
    return false;
}

static char *app_record_next_line(char **cursor)
{
    char *line = *cursor + strspn(*cursor, "\n");
    if (!*line)
        return NULL;
    char *end = line + strcspn(line, "\n");
    if (*end)
        *end++ = '\0';
    *cursor = end;
    return line;
}

static bool app_record_parse(struct app_launch_record *rec, char *text)
{
    char *line = app_record_next_line(&text);
    if (!line || strcmp(line, APP_RECORD_SCHEMA) != 0)
        return false;
    while ((line = app_record_next_line(&text)))
        if (!app_record_field(rec, line))
            return false;
    struct ar_errors errors;
    return app_record_validate(rec, &errors);
}

#if !defined(_WIN32)
static bool app_os_record_load(const char *state_dir, const char *id,
                               struct app_launch_record *rec)
{
    char path[APP_LAUNCH_PATH_MAX], text[APP_RECORD_MAX];
    memset(rec, 0, sizeof(*rec));
    if (strlen(id) > APP_LAUNCH_ID_MAX ||
        !app_record_path(path, sizeof(path), state_dir, id, ".pid"))
        return false;
    memcpy(rec->id, id, strlen(id) + 1);
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return false;
    ssize_t n = read(fd, text, sizeof(text) - 1);
    (void)close(fd);
    if (n <= 0)
        return false;
    text[n] = '\0';
    return app_record_parse(rec, text);
}

#endif /* !_WIN32 */

/* ── public entry points: one definition each ─────────────────────────── */

bool app_launch_state_dir_ready(const char *state_dir)
{
    return app_os_state_dir_ready(state_dir);
}

bool app_launch_record_save(const char *state_dir,
                            const struct app_launch_record *rec)
{
    struct ar_callbacks *cbs = db_app_launch_record_callbacks();
    if (!state_dir || !rec)
        return false;
    AR_BEGIN_SAVE(cbs, "app_launch_record", rec, app_record_validate);
    bool ok = app_record_write(state_dir, rec);
    AR_FINISH_SAVE(cbs, rec, ok);
}

bool app_launch_record_load(const char *state_dir, const char *id,
                            struct app_launch_record *rec)
{
    return app_os_record_load(state_dir, id, rec);
}

bool app_launch_record_remove(const char *state_dir, const char *id)
{
    if (!state_dir || !state_dir[0]) {
        errno = EINVAL;
        return false;
    }
    return app_os_record_remove(state_dir, id);
}
