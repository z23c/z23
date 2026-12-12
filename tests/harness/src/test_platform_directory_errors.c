/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Hermetic POSIX directory failures and Linux socket completion tests. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "test/test_core.h"
#include "platform/directory_compat.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

static int directory_reads_left = -1;
static unsigned directory_children_read;
static bool directory_stale_errno;

static struct dirent *directory_fault_readdir(DIR *dir)
{
    if (directory_reads_left == 0) {
        errno = EIO;
        return NULL;
    }
    struct dirent *entry = readdir(dir);
    if (entry && strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
        directory_children_read++;
        if (directory_reads_left > 0) directory_reads_left--;
    }
    /* An unrelated successful operation is allowed to leave errno nonzero.
     * The caller must clear it immediately before EACH readdir, not once. */
    if (entry && directory_stale_errno) errno = EIO;
    return entry;
}

/* Like the existing codeindex source-local seam, this keeps fault injection
 * out of the production ABI and cannot intercept another test's enumeration. */
#define platform_directory_create fault_directory_create
#define platform_directory_ensure fault_directory_ensure
#define platform_directory_probe_real fault_directory_probe_real
#define platform_directory_canonical_real fault_directory_canonical_real
#define platform_directory_list_real_sorted fault_directory_list_real_sorted
#define platform_directory_list_real_bounded fault_directory_list_real_bounded
#define platform_directory_list_regular_sorted fault_directory_list_regular_sorted
#define platform_directory_list_children_sorted fault_directory_list_children_sorted
#define platform_directory_inventory fault_directory_inventory
#define platform_directory_list_free fault_directory_list_free
#define readdir directory_fault_readdir
#include "../../../platform/modules/platform/src/directory_compat.c"
#undef readdir
#undef platform_directory_list_free
#undef platform_directory_inventory
#undef platform_directory_list_children_sorted
#undef platform_directory_list_regular_sorted
#undef platform_directory_list_real_sorted
#undef platform_directory_list_real_bounded
#undef platform_directory_canonical_real
#undef platform_directory_probe_real
#undef platform_directory_ensure
#undef platform_directory_create

enum directory_kind { DIRECTORY_DIRS, DIRECTORY_FILES, DIRECTORY_BOTH };

static bool directory_fixture_child(const char *root, const char *name,
                                     bool regular)
{
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/%s", root, name);
    if (n <= 0 || (size_t)n >= sizeof(path)) return false;
    if (!regular) return mkdir(path, 0700) == 0;
    FILE *f = fopen(path, "wb");
    return f && fclose(f) == 0;
}

static bool directory_fixture(const char *root, enum directory_kind kind)
{
    if (kind != DIRECTORY_FILES &&
        (!directory_fixture_child(root, "z-dir", false) ||
         !directory_fixture_child(root, "a-dir", false))) return false;
    return kind == DIRECTORY_DIRS ||
        (directory_fixture_child(root, "z-file", true) &&
         directory_fixture_child(root, "a-file", true));
}

static bool directory_fault_list(const char *root, enum directory_kind kind,
                                  struct platform_directory_list *dirs,
                                  struct platform_directory_list *files)
{
    if (kind == DIRECTORY_DIRS) return fault_directory_list_real_sorted(root, dirs);
    if (kind == DIRECTORY_FILES) return fault_directory_list_regular_sorted(root, files);
    return fault_directory_list_children_sorted(root, dirs, files);
}

static int directory_error_case(enum directory_kind kind, int after)
{
    int failures = 0;
    char root[256] = {0};
    struct platform_directory_list dirs = {0}, files = {0};
    TEST("directory enumeration errors refuse and clear every partial list") {
        printf("kind=%d error_after_children=%d\n", kind, after);
        test_make_tmpdir(root, sizeof(root), "directory_errors", "read");
        ASSERT(root[0]);
        ASSERT(directory_fixture(root, kind));
        directory_children_read = 0;
        directory_reads_left = after;
        bool ok = directory_fault_list(root, kind, &dirs, &files);
        directory_reads_left = -1;
        ASSERT_EQ(directory_children_read, (unsigned)after);
        ASSERT(!ok);
        ASSERT(dirs.entries == NULL && dirs.count == 0);
        ASSERT(files.entries == NULL && files.count == 0);
        PASS();
    } _test_next:;
    directory_reads_left = -1;
    platform_directory_list_free(&dirs);
    platform_directory_list_free(&files);
    if (root[0] && test_rm_rf_recursive(root) != 0) failures++;
    return failures;
}

static bool directory_sorted_pair(const struct platform_directory_list *list,
                                   const char *first, const char *last)
{
    return list->count == 2 && !strcmp(list->entries[0].name, first) &&
        !strcmp(list->entries[1].name, last);
}

static int directory_success_case(enum directory_kind kind)
{
    int failures = 0;
    char root[256] = {0}, link_path[512];
    struct platform_directory_list dirs = {0}, files = {0};
    TEST("successful enumeration stays sorted and omits child symlinks") {
        test_make_tmpdir(root, sizeof(root), "directory_errors", "success");
        ASSERT(root[0]);
        ASSERT(directory_fixture(root, DIRECTORY_BOTH));
        ASSERT(snprintf(link_path, sizeof(link_path), "%s/link-dir", root) > 0);
        ASSERT(symlink("a-dir", link_path) == 0);
        ASSERT(snprintf(link_path, sizeof(link_path), "%s/link-file", root) > 0);
        ASSERT(symlink("a-file", link_path) == 0);
        directory_stale_errno = true;
        bool ok = directory_fault_list(root, kind, &dirs, &files);
        directory_stale_errno = false;
        ASSERT(ok);
        if (kind != DIRECTORY_FILES)
            ASSERT(directory_sorted_pair(&dirs, "a-dir", "z-dir"));
        if (kind != DIRECTORY_DIRS) {
            ASSERT(directory_sorted_pair(&files, "a-file", "z-file"));
            ASSERT(files.entries[0].snapshot_valid && files.entries[1].snapshot_valid);
        }
        PASS();
    } _test_next:;
    directory_stale_errno = false;
    platform_directory_list_free(&dirs);
    platform_directory_list_free(&files);
    if (root[0] && test_rm_rf_recursive(root) != 0) failures++;
    return failures;
}
static int directory_bounded_case(void)
{
    int failures = 0; char root[256] = {0};
    struct platform_directory_list dirs = {0}; bool overflow = false;
    TEST("bounded enumeration refuses overflow and errors without partial output") {
        test_make_tmpdir(root, sizeof(root), "directory_errors", "bounded");
        ASSERT(root[0] && directory_fixture(root, DIRECTORY_BOTH));
        ASSERT(fault_directory_list_real_bounded(root, 4, &dirs, &overflow));
        ASSERT(!overflow && directory_sorted_pair(&dirs, "a-dir", "z-dir"));
        fault_directory_list_free(&dirs);
        ASSERT(!fault_directory_list_real_bounded(root, 3, &dirs, &overflow));
        ASSERT(overflow && !dirs.entries && dirs.count == 0);
        directory_reads_left = 1;
        ASSERT(!fault_directory_list_real_bounded(root, 4, &dirs, &overflow));
        directory_reads_left = -1;
        ASSERT(!overflow && !dirs.entries && dirs.count == 0);
        PASS();
    } _test_next:;
    directory_reads_left = -1; fault_directory_list_free(&dirs);
    if (root[0] && test_rm_rf_recursive(root) != 0) failures++;
    return failures;
}

#if defined(__linux__)
#include "platform/socket_compat.h"

/* Keep syscall counters and one-shot failures local to this translation unit,
 * just like the readdir seam above. All successful I/O uses real loopback. */
static unsigned scalar_calls, batch_calls;
static int receive_fault;

static int counted_receive(int fd, struct mmsghdr *msgs, unsigned n, int flags,
                           struct timespec *timeout)
{
    batch_calls++;
    if (receive_fault) {
        errno = receive_fault;
        receive_fault = 0;
        return -1;
    }
    return recvmmsg(fd, msgs, n, flags, timeout);
}

#define sendmsg(...) (++scalar_calls, sendmsg(__VA_ARGS__))
#define recvmsg(...) (++scalar_calls, recvmsg(__VA_ARGS__))
#define sendmmsg(...) (++batch_calls, sendmmsg(__VA_ARGS__))
#define recvmmsg counted_receive
#define zcl_sock_io_associate fault_zcl_sock_io_associate
#define zcl_sock_io_cancel_and_drain fault_zcl_sock_io_cancel_and_drain
#define zcl_sock_io_close fault_zcl_sock_io_close
#define zcl_sock_io_loop_create fault_zcl_sock_io_loop_create
#define zcl_sock_io_loop_destroy fault_zcl_sock_io_loop_destroy
#define zcl_sock_io_open_tcp_overlapped fault_zcl_sock_io_open_tcp_overlapped
#define zcl_sock_io_query_tcp_tuning fault_zcl_sock_io_query_tcp_tuning
#define zcl_sock_io_recvv fault_zcl_sock_io_recvv
#define zcl_sock_io_sendv fault_zcl_sock_io_sendv
#define zcl_sock_io_wait fault_zcl_sock_io_wait
#define zcl_sock_io_wake fault_zcl_sock_io_wake
#include "../../../platform/modules/platform/src/socket_io.c"
#undef recvmmsg
#undef sendmmsg
#undef recvmsg
#undef sendmsg

static bool udp_loopback(zcl_sock_io_socket *sock, zcl_sock_io_loop *loop)
{
    struct sockaddr_in addr = {.sin_family = AF_INET,
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(addr);
    sock->handle = platform_socket_open(AF_INET, SOCK_DGRAM, 0, true, true);
    return sock->handle >= 0 &&
        platform_socket_bind(sock->handle, (struct sockaddr *)&addr, len) == 0 &&
        getsockname(sock->handle, (struct sockaddr *)&addr, &len) == 0 &&
        platform_socket_connect(sock->handle, (struct sockaddr *)&addr, len) == 0 &&
        zcl_sock_io_associate(loop, sock, 1);
}

static int udp_roundtrip(zcl_sock_io_loop *loop, zcl_sock_io_socket *sock, int n)
{
    int failures = 0;
    zcl_sock_io_op ops[ZCL_SOCKET_BATCH_MAX] = {0};
    zcl_sock_io_completion out[ZCL_SOCKET_BATCH_MAX];
    char ids[ZCL_SOCKET_BATCH_MAX], data[ZCL_SOCKET_BATCH_MAX][4];
    TEST("UDP completion loop preserves split vectors and batches ready datagrams") {
        for (int i = 0; i < n; i++) {
            ids[i] = (char)i;
            zcl_sock_io_vec v[] = {{&ids[i], 1}, {"abc", 3}};
            ASSERT_EQ(zcl_sock_io_sendv(sock, ops + i, v, 2), 0);
        }
        ASSERT_EQ(zcl_sock_io_wait(loop, out, n, 1000), n);
        for (int i = 0; i < n; i++) {
            ASSERT(out[i].op == ops + i && !out[i].error && out[i].bytes == 4);
            zcl_sock_io_vec v[] = {{data[i], 2}, {data[i] + 2, 2}};
            ASSERT_EQ(zcl_sock_io_recvv(sock, ops + i, v, 2), 0);
        }
        ASSERT_EQ(zcl_sock_io_wait(loop, out, n, 1000), n);
        for (int i = 0; i < n; i++) {
            ASSERT(out[i].op == ops + i && !out[i].error && out[i].bytes == 4);
            ASSERT(data[i][0] == ids[i] && !memcmp(data[i] + 1, "abc", 3));
        }
        PASS();
    } _test_next:;
    for (int i = 0; i < n; i++) {
        zcl_sock_io_op *op = ops + i;
        if (!zcl_sock_io_cancel_and_drain(sock, &op, 1)) failures++;
    }
    return failures;
}

static int udp_prefix(zcl_sock_io_loop *loop, zcl_sock_io_socket *sock)
{
    static char large[65536];
    char data[3] = {0};
    int failures = 0;
    zcl_sock_io_op ops[3] = {0};
    zcl_sock_io_op *pending[] = {ops, ops + 1, ops + 2};
    zcl_sock_io_completion out[3];
    zcl_sock_io_vec sends[] = {{"ab", 2}, {large, sizeof large}, {"c", 1}};
    TEST("UDP partial prefix, EMSGSIZE, truncation and interrupted suffix") {
        ASSERT_EQ(zcl_sock_io_sendv(sock, ops, sends, ZCL_SOCK_IO_MAX_VECTORS + 1), EINVAL);
        for (int i = 0; i < 3; i++)
            ASSERT_EQ(zcl_sock_io_sendv(sock, ops + i, sends + i, 1), 0);
        ASSERT_EQ(zcl_sock_io_wait(loop, out, 3, 1000), 1);
        ASSERT(out[0].op == ops && !out[0].error && sock->pending == 2);
        ASSERT_EQ(zcl_sock_io_wait(loop, out, 3, 1000), 1);
        ASSERT(out[0].op == ops + 1 && out[0].error == EMSGSIZE && sock->pending == 1);
        ASSERT_EQ(zcl_sock_io_wait(loop, out, 3, 1000), 1);
        ASSERT(out[0].op == ops + 2 && !out[0].error);
        for (int i = 0; i < 3; i++) {
            zcl_sock_io_vec v = {data + i, 1};
            ASSERT_EQ(zcl_sock_io_recvv(sock, ops + i, &v, 1), 0);
        }
        ASSERT_EQ(zcl_sock_io_wait(loop, out, 1, 1000), 1);
        ASSERT(out[0].op == ops && out[0].error == EMSGSIZE && out[0].bytes == 1);
        receive_fault = EAGAIN;
        ASSERT_EQ(zcl_sock_io_wait(loop, out, 3, 1000), 0);
        ASSERT_EQ(sock->pending, 2);
        receive_fault = EINTR;
        ASSERT_EQ(zcl_sock_io_wait(loop, out, 3, 1000), 1);
        ASSERT(out[0].op == ops + 1 && !out[0].error && sock->pending == 1);
        ASSERT(data[0] == 'a' && data[1] == 'c');
        ASSERT_EQ(zcl_sock_io_wait(loop, out, 3, 0), 0);
        PASS();
    } _test_next:;
    receive_fault = 0;
    if (!zcl_sock_io_cancel_and_drain(sock, pending, 3)) failures++;
    return failures;
}

static int udp_completion_cases(void)
{
    int failures = 0;
    zcl_sock_io_loop *loop = zcl_sock_io_loop_create(ZCL_SOCKET_BATCH_MAX);
    zcl_sock_io_socket sock = {.handle = PLATFORM_SOCKET_INVALID};
    if (!loop || !udp_loopback(&sock, loop)) {
        if (sock.handle >= 0) platform_socket_close(sock.handle);
        if (loop) zcl_sock_io_loop_destroy(loop);
        return 1;
    }
    scalar_calls = batch_calls = 0;
    for (unsigned i = 0; i < ZCL_SOCKET_BATCH_MAX && !failures; i++)
        failures += udp_roundtrip(loop, &sock, 1);
    if (!failures) failures += udp_roundtrip(loop, &sock, ZCL_SOCKET_BATCH_MAX);
    TEST("UDP syscall count for equal scalar and batched payloads") {
        ASSERT_EQ(scalar_calls, 2 * ZCL_SOCKET_BATCH_MAX);
        ASSERT_EQ(batch_calls, 2);
        PASS();
    } _test_next:;
    if (!failures) failures += udp_prefix(loop, &sock);
    if (!zcl_sock_io_close(&sock)) failures++;
    if (!zcl_sock_io_loop_destroy(loop)) failures++;
    return failures;
}
#undef zcl_sock_io_associate
#undef zcl_sock_io_cancel_and_drain
#undef zcl_sock_io_close
#undef zcl_sock_io_loop_create
#undef zcl_sock_io_loop_destroy
#undef zcl_sock_io_open_tcp_overlapped
#undef zcl_sock_io_query_tcp_tuning
#undef zcl_sock_io_recvv
#undef zcl_sock_io_sendv
#undef zcl_sock_io_wait
#undef zcl_sock_io_wake
#endif
int test_platform_directory_errors(void)
{
    int failures = 0;
    failures += directory_bounded_case();
#if defined(__linux__)
    failures += udp_completion_cases();
#endif
    for (enum directory_kind kind = DIRECTORY_DIRS; kind <= DIRECTORY_BOTH; kind++) {
        failures += directory_error_case(kind, 0);
        failures += directory_error_case(kind, 1);
        failures += directory_success_case(kind);
    }
    return failures;
}
#else
int test_platform_directory_errors(void)
{
    printf("POSIX readdir fault injection not applicable on Windows\n");
    return 0;
}
#endif
