/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: os_sandbox - the Linux seccomp-bpf half of the process-confinement
 * builders. It owns the syscall policy tables (the session child deny-set,
 * the node steady-state deny-set, and the -confine / -confine=serving
 * allow-sets), compiles them into sock_filter programs, and installs the
 * filter on every thread via the seccomp(2)+TSYNC syscall (prctl fallback),
 * recording which mechanism installed it for the confinement witness.
 *
 * Split out of os_sandbox_linux.c (which keeps the witness state, the
 * Landlock enforcement half, the rlimits/process-budget/namespaces
 * builders, and the enter() composer) along the seccomp seam so both
 * halves stay independently editable under the file-size ceiling.
 *
 * Raw syscalls (prctl, seccomp via prctl or the seccomp(2) syscall) live
 * here because platform/modules/platform is the blessed raw-OS layer. The
 * seccomp header group is feature-tested with __has_include so a build on
 * an older kernel still COMPILES - the builders degrade at RUNTIME
 * (returning a typed zcl_result), never at compile time.
 *
 * Compiled only on Linux (the Makefile filter-outs pair this file with
 * os_sandbox_linux.c); the portable stub carries the same entry points. */

#define _GNU_SOURCE

#include "platform/os_sandbox.h"
#include "os_sandbox_seccomp_internal.h"

#include <errno.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

/* Feature detection (degrade at runtime, not compile-time). */
#if defined(__has_include)
#  if __has_include(<linux/seccomp.h>) && __has_include(<linux/filter.h>) \
       && __has_include(<linux/audit.h>)
#    define ZCL_HAVE_SECCOMP 1
#    include <linux/seccomp.h>
#    include <linux/filter.h>
#  endif
#endif

/* Landlock syscall numbers - supply fallbacks so the code compiles even where
 * the C library headers predate them (they are stable across arches on the
 * mainline ABI). */
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule 445
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif

/* SECCOMP_RET_KILL_PROCESS (kernel >= 4.14). Fall back to the raw value where
 * an older <linux/seccomp.h> only defines SECCOMP_RET_KILL (== kill thread). */
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

/* seccomp(2) mode + TSYNC flag (kernel >= 3.17). The seccomp(2) syscall with
 * SECCOMP_FILTER_FLAG_TSYNC installs the filter on EVERY thread of the calling
 * process atomically - unlike prctl(PR_SET_SECCOMP), which confines only the
 * calling thread and its later descendants. Fallbacks let this compile against
 * a libc predating the seccomp(2) wrapper/flag; on x86_64 __NR_seccomp==317. */
#ifndef __NR_seccomp
#define __NR_seccomp 317
#endif
#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 1
#endif
#ifndef SECCOMP_FILTER_FLAG_TSYNC
#define SECCOMP_FILTER_FLAG_TSYNC (1UL << 0)
#endif

/* Which mechanism actually installed the seccomp filter, recorded so the
 * `sandbox` witness can prove thread coverage rather than intent: TSYNC means
 * the filter reached ALL threads atomically; PRCTL means only the caller +
 * later descendants. Atomic because the witness reads it from another thread. */
enum seccomp_install_method {
    SECCOMP_INSTALL_NONE = 0,
    SECCOMP_INSTALL_TSYNC,
    SECCOMP_INSTALL_PRCTL,
};
static _Atomic int g_seccomp_install_method = SECCOMP_INSTALL_NONE;
static _Atomic size_t g_last_len; /* length of the last installed filter (tests) */

/* Cleared when a seccomp ALLOW-list is installed that omits prctl(2) or
 * landlock_restrict_self(2) - the two syscalls a retrofit Landlock join
 * makes. Under such a filter the join is not a failure, it is a process
 * KILL, so the retrofit primitive must refuse to attempt it. */
static _Atomic bool g_retrofit_join_permitted = true;

bool os_sandbox_retrofit_join_permitted(void)
{
    return atomic_load(&g_retrofit_join_permitted);
}

/* Cross-TU seam (see os_sandbox_seccomp_internal.h): the unconfined
 * verdict in os_sandbox_linux.c reads this rather than file state. */
bool os_sandbox_internal_seccomp_filter_installed(void)
{
    return atomic_load(&g_seccomp_install_method) != SECCOMP_INSTALL_NONE;
}

const char *os_sandbox_seccomp_install_method(void)
{
    switch (atomic_load(&g_seccomp_install_method)) {
    case SECCOMP_INSTALL_TSYNC: return "tsync";
    case SECCOMP_INSTALL_PRCTL: return "prctl";
    default:                    return "";
    }
}

bool os_sandbox_seccomp_tsync_active(void)
{
    return atomic_load(&g_seccomp_install_method) == SECCOMP_INSTALL_TSYNC;
}

bool os_sandbox_seccomp_supported(void)
{
#ifdef ZCL_HAVE_SECCOMP
    return true;
#else
    return false;
#endif
}

/* -- seccomp-bpf deny-list ----------------------------------------------- */

/* The session child's deny-set. Guarded __NR_* so a syscall absent on this
 * arch (e.g. socketcall on x86_64) is simply omitted - never a build break. */
static const int g_session_denied[] = {
    /* code execution / process creation */
    __NR_execve, __NR_execveat,
    __NR_clone,
#ifdef __NR_clone3
    __NR_clone3,
#endif
#ifdef __NR_fork
    __NR_fork,
#endif
#ifdef __NR_vfork
    __NR_vfork,
#endif
    /* the socket family (NEWNET already isolates; belt-and-suspenders - a
     * pre-passed control fd is used via read/write, not a new socket) */
    __NR_socket,
#ifdef __NR_socketcall
    __NR_socketcall,
#endif
    __NR_socketpair, __NR_connect, __NR_bind, __NR_listen,
    __NR_accept, __NR_accept4, __NR_setsockopt, __NR_getsockopt,
    /* io_uring: IORING_OP_SOCKET/CONNECT open sockets with no socket(2)
     * call for the deny rules above to see (same rationale as the plugin
     * and terminal-worker sets). */
#ifdef __NR_io_uring_setup
    __NR_io_uring_setup,
#endif
#ifdef __NR_io_uring_enter
    __NR_io_uring_enter,
#endif
#ifdef __NR_io_uring_register
    __NR_io_uring_register,
#endif
    /* debugging / cross-process memory */
    __NR_ptrace, __NR_process_vm_readv, __NR_process_vm_writev,
    /* mount / namespace escape */
    __NR_mount, __NR_umount2, __NR_pivot_root, __NR_setns, __NR_unshare,
    /* kernel surface */
    __NR_bpf, __NR_kexec_load, __NR_kexec_file_load,
    __NR_init_module, __NR_finit_module, __NR_delete_module,
    __NR_perf_event_open,
    /* keyrings */
    __NR_add_key, __NR_request_key, __NR_keyctl,
    /* handle-based open bypass */
    __NR_open_by_handle_at,
};

const int *os_sandbox_session_denied_syscalls(size_t *count_out)
{
    if (count_out)
        *count_out = sizeof(g_session_denied) / sizeof(g_session_denied[0]);
    return g_session_denied;
}

/* The resident node's deny-set: execution + escape ONLY. Deliberately omits
 * the socket/clone/fork family the session set forbids - a running node opens
 * peer sockets and spawns threads, so those must stay allowed. */
static const int g_node_steady_denied[] = {
    /* code execution */
    __NR_execve, __NR_execveat,
    /* debugging / cross-process memory */
    __NR_ptrace, __NR_process_vm_readv, __NR_process_vm_writev,
    /* mount / namespace escape */
    __NR_mount, __NR_umount2, __NR_pivot_root, __NR_setns, __NR_unshare,
    /* kernel surface */
    __NR_bpf, __NR_kexec_load, __NR_kexec_file_load,
    __NR_init_module, __NR_finit_module, __NR_delete_module,
    __NR_perf_event_open,
    /* keyrings */
    __NR_add_key, __NR_request_key, __NR_keyctl,
    /* handle-based open bypass */
    __NR_open_by_handle_at,
};

const int *os_sandbox_node_steady_denied_syscalls(size_t *count_out)
{
    if (count_out)
        *count_out = sizeof(g_node_steady_denied) /
                     sizeof(g_node_steady_denied[0]);
    return g_node_steady_denied;
}

#ifdef ZCL_HAVE_SECCOMP
#ifdef __NR_pkey_mprotect
#define SC_WX_INSNS 15u
#define SC_NR_PKEY __NR_pkey_mprotect
#else
#define SC_WX_INSNS 10u
#define SC_NR_PKEY (-1)
#endif
/* W^X: PROT_EXEC (args[2]) on mmap/mprotect/pkey_mprotect is killed; each block
 * reloads nr. FILE_EXEC is NOT W^X: it only stops anonymous/fd -1/PROT_WRITE maps. */
#define SC_ARG(n) offsetof(struct seccomp_data, args[n])
#define SC_KILL BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)
#define SC_LD(off) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (off))
static void sc_emit_wx(struct sock_filter *filt, size_t *kp,
                       enum os_sandbox_wx mode)
{
    const int wx[3] = { __NR_mmap, __NR_mprotect, SC_NR_PKEY };
    for (int i = 0; i < 3; i++) {
        if (wx[i] < 0) continue;
        const uint32_t nr = (uint32_t)wx[i];
        const struct sock_filter strict[5] = {
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 4), SC_LD(SC_ARG(2)),
            BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x4 /*PROT_EXEC*/, 0, 1),
            SC_KILL, SC_LD(offsetof(struct seccomp_data, nr)) };
        const struct sock_filter fexec[12] = {
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 10), SC_LD(SC_ARG(2)),
            BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x4 /*PROT_EXEC*/, 0, 8),
            BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x2 /*PROT_WRITE*/, 0, 1),
            SC_KILL, SC_LD(SC_ARG(3)),
            BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x20 /*MAP_ANONYMOUS*/, 0, 1),
            SC_KILL, SC_LD(SC_ARG(4)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0xffffffffu /*fd -1*/, 0, 1),
            SC_KILL, SC_LD(offsetof(struct seccomp_data, nr)) };
        bool fe = wx[i] == __NR_mmap && mode == OS_SANDBOX_WX_FILE_EXEC;
        memcpy(filt + *kp, fe ? fexec : strict, (fe ? 12u : 5u) * sizeof *strict);
        *kp += fe ? 12u : 5u;
    }
}

/* Syscalls that fail with ENOSYS instead of killing (clone3: libc then falls
 * back to clone). 2 instructions each; the accumulator stays nr. */
static void sc_emit_enosys(struct sock_filter *filt, size_t *kp,
                           const int *list, size_t n)
{
    size_t k = *kp;
    for (size_t i = 0; i < n; i++) {
        filt[k++] = (struct sock_filter)BPF_JUMP(
            BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)list[i], 0, 1);
        filt[k++] = (struct sock_filter)BPF_STMT(
            BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA));
    }
    *kp = k;
}

/* clone is allowed ONLY with CLONE_THREAD in the low 32 bits of args[0]
 * (x86_64 flags word); every other clone is killed. 6 instructions. */
#define SC_CLONE_THREAD 0x00010000u
#define SC_CLONE_THREAD_INSNS 6u
static void sc_emit_clone_threads(struct sock_filter *filt, size_t *kp)
{
    size_t k = *kp;
    filt[k++] = (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_clone, 0, 4);
    filt[k++] = (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
    filt[k++] = (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JSET | BPF_K, SC_CLONE_THREAD, 1, 0);
    filt[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    filt[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    filt[k++] = (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    *kp = k;
}

/* Plain denies: 2 instructions each (compare, RET KILL skipped on jf=1). */
static void sc_emit_deny(struct sock_filter *filt, size_t *kp,
                         const int *denied, size_t n)
{
    size_t k = *kp;
    for (size_t i = 0; i < n; i++) {
        filt[k++] = (struct sock_filter)BPF_JUMP(
            BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)denied[i], 0, 1);
        filt[k++] = (struct sock_filter)BPF_STMT(
            BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    }
    *kp = k;
}

/* Arch check (kill any non-x86_64 caller: a 32-bit compat syscall would slip
 * a different numbering past the nr comparisons), then load nr: 4 insns. */
static void sc_emit_preamble(struct sock_filter *filt, size_t *kp)
{
    size_t k = *kp;
    filt[k++] = (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    filt[k++] = (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JEQ | BPF_K, ZCL_SECCOMP_AUDIT_ARCH, 1, 0);
    filt[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    filt[k++] = (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    *kp = k;
}

/* ABI guard, deny-style builders only (default ALLOW passes unlisted numbers).
 * x32 shares AUDIT_ARCH_X86_64: __X32_SYSCALL_BIT is 0x40000000 (asm/unistd.h),
 * its table is 512..547 (asm/unistd_x32.h; kernel arch/x86/entry/syscalls/
 * syscall_64.tbl), and pre-5.4 kernels took 512..547 bare. Both die right after
 * the nr load, before the W^X, ENOSYS and deny compares. Allow-list: default
 * KILL on full equality, no guard needed. */
#if defined(__x86_64__)
#define SC_ABI_GUARD_INSNS 5u
static void sc_emit_abi_guard(struct sock_filter *filt, size_t *kp)
{
    size_t k = *kp;
    filt[k++] = (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JSET | BPF_K, UINT32_C(0x40000000), 0, 1);
    filt[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    filt[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 512u, 0, 2);
    filt[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, 547u, 1, 0);
    filt[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    *kp = k;
}
#else
#define SC_ABI_GUARD_INSNS 0u
static void sc_emit_abi_guard(struct sock_filter *filt, size_t *kp) { (void)filt; (void)kp; }
#endif

/* Install on ALL threads atomically via seccomp(2)+TSYNC. 0 = installed on
 * every thread; >0 = tid with an incompatible filter (fail closed, no partial
 * coverage); ENOSYS = no seccomp(2), fall back to prctl; other = fail closed. */
static struct zcl_result sc_install(struct sock_filter *filt, size_t k)
{
    struct sock_fprog prog = {
        .len = (unsigned short)k,
        .filter = filt,
    };
    atomic_store(&g_last_len, k);
    errno = 0;
    long tsync = syscall(__NR_seccomp, (long)SECCOMP_SET_MODE_FILTER,
                         (long)SECCOMP_FILTER_FLAG_TSYNC, &prog);
    if (tsync == 0) {
        atomic_store(&g_seccomp_install_method, SECCOMP_INSTALL_TSYNC);
        return ZCL_OK;
    }
    if (tsync > 0)
        return ZCL_ERR(OS_SANDBOX_ERR_SECCOMP,
                       "seccomp(TSYNC) could not synchronise thread tid=%ld "
                       "(incompatible pre-existing filter) \u2014 refusing partial "
                       "coverage", tsync);
    if (errno != ENOSYS)
        return ZCL_ERR(OS_SANDBOX_ERR_SECCOMP,
                       "seccomp(SET_MODE_FILTER, TSYNC) failed errno=%d (%s) "
                       "(no_new_privs run first?)", errno, strerror(errno));

    /* prctl: calling thread + descendants only (recorded in install_method). */
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) != 0)
        return ZCL_ERR(OS_SANDBOX_ERR_SECCOMP,
                       "prctl(PR_SET_SECCOMP) failed errno=%d (%s) "
                       "(no_new_privs run first?)", errno, strerror(errno));
    atomic_store(&g_seccomp_install_method, SECCOMP_INSTALL_PRCTL);
    return ZCL_OK;
}
#endif /* ZCL_HAVE_SECCOMP */

struct zcl_result os_sandbox_seccomp_deny_ext(
    const int *denied, size_t n_denied, enum os_sandbox_wx deny_exec_mmap,
    const int *enosys, size_t n_enosys, bool clone_threads_only)
{
#ifndef ZCL_HAVE_SECCOMP
    (void)denied; (void)n_denied; (void)deny_exec_mmap;
    (void)enosys; (void)n_enosys; (void)clone_threads_only;
    return ZCL_ERR(OS_SANDBOX_ERR_SECCOMP_UNAVAILABLE,
                   "seccomp headers absent at build time");
#else
    if ((n_denied > 0 && denied == NULL) || (n_enosys > 0 && enosys == NULL))
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "syscall list is NULL");

    /* Exact length: 4 (arch check + nr load) + SC_ABI_GUARD_INSNS + 5 per W^X
     * syscall (when on) + the clone block (when on) + 2 per ENOSYS / denied
     * syscall + 1 tail (default allow). */
    enum { MAX_FILTER = 512 };
    size_t extra = 4u + SC_ABI_GUARD_INSNS + 1u +
                   (deny_exec_mmap ? SC_WX_INSNS : 0u) +
                   (deny_exec_mmap == OS_SANDBOX_WX_FILE_EXEC ? 7u : 0u) +
                   (clone_threads_only ? SC_CLONE_THREAD_INSNS : 0u);
    size_t cap = (MAX_FILTER - extra) / 2; /* counts are checked by subtraction: no wrap */
    if (n_denied > cap || n_enosys > cap - n_denied)
        return ZCL_ERR(OS_SANDBOX_ERR_TOO_MANY_RULES,
                       "denied set too large (%zu + %zu) for the BPF filter bound",
                       n_denied, n_enosys);

    struct sock_filter filt[MAX_FILTER];
    size_t k = 0;

    sc_emit_preamble(filt, &k);

    sc_emit_abi_guard(filt, &k);
    if (deny_exec_mmap) sc_emit_wx(filt, &k, deny_exec_mmap);
    sc_emit_enosys(filt, &k, enosys, n_enosys);
    if (clone_threads_only) sc_emit_clone_threads(filt, &k);
    sc_emit_deny(filt, &k, denied, n_denied);

    /* Default: allow. */
    filt[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    return sc_install(filt, k);
#endif
}

struct zcl_result os_sandbox_seccomp_deny(const int *denied, size_t n_denied,
                                          bool deny_exec_mmap)
{
    return os_sandbox_seccomp_deny_ext(denied, n_denied, deny_exec_mmap,
                                       NULL, 0, false);
}

/* -- seccomp-bpf ALLOW-list (the -confine profile) ----------------------- */

/* The resident node's -confine allow-set: the empirically-derived steady-state
 * syscalls a booted node needs for status RPC, SELECT-only storage queries,
 * SQLite (WAL) file I/O, malloc, timers, and RNG (derived via the reproducible
 * harness in tests/harness/src/test_confine.c - each syscall was added only after a
 * candidate filter KILLed the representative confined ops without it). One line
 * per entry, grouped and commented. Guarded __NR_* so a syscall absent on this
 * arch is simply omitted, never a build break. Everything NOT here is
 * SECCOMP_RET_KILL_PROCESS - notably the socket family, execve/clone, ptrace,
 * mount/namespace, and kernel-surface syscalls are absent by design so a
 * network-facing parser compromise that reaches for them dies loudly.
 *
 * SCOPE CAVEAT: this set is the steady-state baseline for status RPC + storage
 * queries + local file/db work. It intentionally does NOT yet include the
 * socket/connect/accept family, so a node that is actively doing P2P/HTTPS I/O
 * would be SIGSYS-killed under -confine. Widening the set to cover a networking
 * node is a deliberate soak-gated step (strace a live node under load, add the
 * observed socket/epoll/sendmsg set) before -confine's default can flip - see
 * the -confine help text and tests/harness/src/test_confine.c. */
static const int g_node_confine_allowed[] = {
    /* -- file I/O ------------------------------------------------------ */
    __NR_read, __NR_write, __NR_close, __NR_openat, __NR_lseek,
    __NR_pread64, __NR_pwrite64, __NR_readv, __NR_writev,
#ifdef __NR_open
    __NR_open,           /* some glibc paths still use open() not openat() */
#endif
    /* -- stat family --------------------------------------------------- */
    __NR_fstat, __NR_newfstatat, __NR_statx,
#ifdef __NR_stat
    __NR_stat,
#endif
#ifdef __NR_lstat
    __NR_lstat,
#endif
    __NR_fstatfs, __NR_statfs,
    /* -- memory (malloc arenas + SQLite mmap) -------------------------- */
    __NR_mmap, __NR_munmap, __NR_mprotect, __NR_mremap, __NR_madvise, __NR_brk,
#ifdef __NR_mincore
    __NR_mincore,        /* cold-prefix refault reclaim samples residency */
#endif
    /* -- sync / concurrency -------------------------------------------- */
    __NR_futex,
    /* -- time / random ------------------------------------------------- */
    __NR_clock_gettime, __NR_gettimeofday, __NR_clock_nanosleep, __NR_nanosleep,
    __NR_getrandom,
    /* -- signals (handler install + clean unwind on shutdown) ---------- */
    __NR_rt_sigaction, __NR_rt_sigprocmask, __NR_rt_sigreturn, __NR_sigaltstack,
    /* -- identity ------------------------------------------------------ */
    __NR_getpid, __NR_gettid, __NR_getuid, __NR_geteuid, __NR_getgid,
    __NR_getegid,
    /* -- fd control / durability --------------------------------------- */
    __NR_fcntl, __NR_fsync, __NR_fdatasync, __NR_ftruncate,
    __NR_dup, __NR_dup3,
#ifdef __NR_dup2
    __NR_dup2,
#endif
    /* -- directory / path ops (SQLite journal/WAL rename+unlink) -------- */
    __NR_getdents64, __NR_readlinkat, __NR_getcwd,
    __NR_unlinkat, __NR_renameat2,
#ifdef __NR_readlink
    __NR_readlink,
#endif
#ifdef __NR_unlink
    __NR_unlink,
#endif
#ifdef __NR_rename
    __NR_rename,
#endif
#ifdef __NR_renameat
    __NR_renameat,
#endif
#ifdef __NR_mkdir
    __NR_mkdir,
#endif
#ifdef __NR_rmdir
    __NR_rmdir,
#endif
#ifdef __NR_access
    __NR_access,
#endif
    __NR_faccessat,
#ifdef __NR_faccessat2
    __NR_faccessat2,
#endif
    __NR_umask, __NR_fchmod, __NR_chmod, __NR_chdir,
    /* -- scheduling / sysinfo (RSS sampling, thread affinity) ---------- */
    __NR_sched_getaffinity, __NR_sched_yield, __NR_sysinfo,
    __NR_prlimit64, __NR_getrusage, __NR_uname,
    /* -- poll / event loop (HTTPS/RPC reactor, pipe self-wake) --------- */
    __NR_poll, __NR_ppoll, __NR_epoll_create1, __NR_epoll_ctl,
    __NR_epoll_wait, __NR_epoll_pwait, __NR_pipe2, __NR_eventfd2,
    __NR_restart_syscall,
    /* -- exit ---------------------------------------------------------- */
    __NR_exit, __NR_exit_group,
};

const int *os_sandbox_node_confine_allowed_syscalls(size_t *count_out)
{
    if (count_out)
        *count_out = sizeof(g_node_confine_allowed) /
                     sizeof(g_node_confine_allowed[0]);
    return g_node_confine_allowed;
}

/* The resident node's -confine=serving allow-set: g_node_confine_allowed
 * (the strict steady set, listed above) PLUS the socket-family syscalls the
 * code actually uses for P2P/HTTPS/onion I/O (verified by a source sweep -
 * `grep -rln` over core/modules/net, engine/modules/rpc, app/controllers, engine/composition/src, src for
 * each call; re-run that sweep before trusting this comment stale). The
 * strict -confine profile deliberately omits sockets entirely (SCOPE CAVEAT
 * above); this profile is the one to pass -confine=serving so a node doing
 * real network I/O is not SIGSYS-killed at its first accept()/recv()/
 * connect() after sr_confine_enter (engine/composition/src/boot.c). accept4() is NOT
 * included: the node's listener call sites (net.c, https_server.c,
 * file_service.c, httpserver.c) all use accept(), not accept4() - only
 * tools/zcl_portfwd.c (a separate standalone tool, not linked into the node
 * binary) uses accept4(). sendmsg/recvmsg have no direct node call site
 * today either, but are included per the serving-profile spec (glibc's
 * resolver and future socket-option paths can reach for them) - the
 * confined-serving test proves the currently-used ops still work; if a
 * future syscall need appears, extend this array as test_confine.c fails. */
static const int g_node_confine_serving_allowed[] = {
    /* -- everything the strict steady profile already allows ------------ */
    __NR_read, __NR_write, __NR_close, __NR_openat, __NR_lseek,
    __NR_pread64, __NR_pwrite64, __NR_readv, __NR_writev,
#ifdef __NR_open
    __NR_open,
#endif
    __NR_fstat, __NR_newfstatat, __NR_statx,
#ifdef __NR_stat
    __NR_stat,
#endif
#ifdef __NR_lstat
    __NR_lstat,
#endif
    __NR_fstatfs, __NR_statfs,
    __NR_mmap, __NR_munmap, __NR_mprotect, __NR_mremap, __NR_madvise, __NR_brk,
#ifdef __NR_mincore
    __NR_mincore,
#endif
    __NR_futex,
    __NR_clock_gettime, __NR_gettimeofday, __NR_clock_nanosleep, __NR_nanosleep,
    __NR_getrandom,
    __NR_rt_sigaction, __NR_rt_sigprocmask, __NR_rt_sigreturn, __NR_sigaltstack,
    __NR_getpid, __NR_gettid, __NR_getuid, __NR_geteuid, __NR_getgid,
    __NR_getegid,
    __NR_fcntl, __NR_fsync, __NR_fdatasync, __NR_ftruncate,
    __NR_dup, __NR_dup3,
#ifdef __NR_dup2
    __NR_dup2,
#endif
    __NR_getdents64, __NR_readlinkat, __NR_getcwd,
    __NR_unlinkat, __NR_renameat2,
#ifdef __NR_readlink
    __NR_readlink,
#endif
#ifdef __NR_unlink
    __NR_unlink,
#endif
#ifdef __NR_rename
    __NR_rename,
#endif
#ifdef __NR_renameat
    __NR_renameat,
#endif
#ifdef __NR_mkdir
    __NR_mkdir,
#endif
#ifdef __NR_rmdir
    __NR_rmdir,
#endif
#ifdef __NR_access
    __NR_access,
#endif
    __NR_faccessat,
#ifdef __NR_faccessat2
    __NR_faccessat2,
#endif
    __NR_umask, __NR_fchmod, __NR_chmod, __NR_chdir,
    __NR_sched_getaffinity, __NR_sched_yield, __NR_sysinfo,
    __NR_prlimit64, __NR_getrusage, __NR_uname,
    __NR_poll, __NR_ppoll, __NR_epoll_create1, __NR_epoll_ctl,
    __NR_epoll_wait, __NR_epoll_pwait, __NR_pipe2, __NR_eventfd2,
    __NR_restart_syscall,
    __NR_exit, __NR_exit_group,

    /* -- socket family: the serving-profile addition -------------------
     * One entry per syscall, each commented with the subsystem(s) that call
     * it (grep-verified against core/modules/net + engine/modules/rpc + app/controllers). */
    __NR_socket,     /* net.c listener + connman.c outbound dialer + nat.c +
                       * netbase.c dialer + rom_fetch.c + https_server.c +
                       * file_service.c + httpserver.c (RPC) listen sockets */
    __NR_bind,       /* net.c listener, https_server.c, file_service.c,
                       * httpserver.c (RPC) - bind the listen socket */
    __NR_listen,     /* net.c listener, https_server.c, file_service.c,
                       * httpserver.c (RPC) - mark socket passive */
    __NR_accept,     /* net.c listener, https_server.c, file_service.c,
                       * httpserver.c (RPC) - accept inbound connections;
                       * the code calls accept(), NOT accept4() (confirmed:
                       * the only accept4() call site is the standalone
                       * tools/zcl_portfwd.c, not part of the node binary) */
    __NR_connect,    /* connman.c reactor (outbound peer dial), nat.c
                       * (UPnP/STUN probes), netbase.c dialer, rom_fetch.c
                       * (ROM peer fetch), engine/modules/rpc/legacy_rpc_client.c,
                       * engine/modules/rpc/client.c */
#ifdef __NR_send
    __NR_send,       /* some arches expose a dedicated send() syscall; on
                       * x86_64 glibc's send() is a wrapper over sendto()
                       * (below) - guarded so this stays portable rather than
                       * a build break where __NR_send is absent */
#endif
    __NR_sendto,     /* net.c peer writer, nat.c (UDP UPnP/STUN datagrams),
                       * ws_events.c (websocket event push),
                       * engine/modules/rpc/legacy_rpc_client.c,
                       * engine/controllers/rpc_client.c - the raw syscall
                       * behind glibc's send()/sendto() on x86_64 */
    __NR_sendmsg,    /* no direct node call site today (grep-verified); kept
                       * for glibc resolver / future scatter-gather socket
                       * writes - the serving test does not exercise it, add
                       * a real call site + test before trusting coverage */
#ifdef __NR_recv
    __NR_recv,       /* some arches expose a dedicated recv() syscall; on
                       * x86_64 glibc's recv() is a wrapper over recvfrom()
                       * (below) - guarded so this stays portable rather than
                       * a build break where __NR_recv is absent */
#endif
    __NR_recvfrom,   /* rom_fetch.c, connman.c reactor, file_service.c,
                       * nat.c (UDP UPnP/STUN datagrams),
                       * engine/modules/rpc/legacy_rpc_client.c,
                       * engine/controllers/rpc_client.c - the raw syscall
                       * behind glibc's recv()/recvfrom() on x86_64 */
    __NR_recvmsg,    /* no direct node call site today (grep-verified); kept
                       * for glibc resolver / future scatter-gather socket
                       * reads - same caveat as sendmsg above */
    __NR_getsockopt, /* netbase.c, rom_fetch.c, file_service.c - SO_ERROR
                       * poll after a non-blocking connect() */
    __NR_setsockopt, /* netbase.c, nat.c, rom_fetch.c, https_server.c,
                       * engine/modules/rpc/legacy_rpc_client.c, engine/modules/rpc/client.c,
                       * engine/modules/rpc/httpserver.c, engine/controllers/api_controller.c,
                       * engine/controllers/explorer_controller.c,
                       * engine/controllers/wallet_view_helpers.c, net.c -
                       * SO_REUSEADDR / TCP_NODELAY / socket timeouts */
    __NR_shutdown,   /* https_server.c, engine/modules/rpc/rpc_timeout.c,
                       * engine/modules/rpc/httpserver.c, file_service.c - half-close
                       * on connection teardown */
    __NR_select,     /* rom_fetch.c, connman.c reactor, file_service.c -
                       * non-blocking connect()/readiness wait (poll/ppoll/
                       * epoll_* already covered the steady set above) */
#ifdef __NR_pselect6
    __NR_pselect6,   /* glibc's select() wrapper does NOT invoke the raw
                       * select syscall on this libc/kernel - it converts the
                       * timeval to a timespec and calls pselect6 instead
                       * (confirmed by strace); the confined-serving test's
                       * select() call SIGSYS-killed without this entry even
                       * with __NR_select present. Keep both: __NR_select is
                       * the spec-named syscall, __NR_pselect6 is what the
                       * libc actually emits. */
#endif
    __NR_getsockname, /* nat.c - read back the local address/port of a
                        * socket (UPnP/STUN local-endpoint discovery); found
                        * by the same source sweep, not in the task's
                        * original enumeration but genuinely called */
};

const int *os_sandbox_node_confine_serving_allowed_syscalls(size_t *count_out)
{
    if (count_out)
        *count_out = sizeof(g_node_confine_serving_allowed) /
                     sizeof(g_node_confine_serving_allowed[0]);
    return g_node_confine_serving_allowed;
}

struct zcl_result os_sandbox_seccomp_allow(const int *allowed, size_t n_allowed)
{
#ifndef ZCL_HAVE_SECCOMP
    (void)allowed;
    (void)n_allowed;
    return ZCL_ERR(OS_SANDBOX_ERR_SECCOMP_UNAVAILABLE,
                   "seccomp headers absent at build time");
#else
    if (n_allowed > 0 && allowed == NULL)
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG,
                       "n_allowed>0 but allowed==NULL");

    /* Record whether a retrofit Landlock join stays SURVIVABLE under this
     * allow-list. The join calls prctl(PR_SET_NO_NEW_PRIVS) then
     * landlock_restrict_self(2); if either is outside the allow-set the join
     * is a process KILL, not an error return, so the retrofit primitive must
     * refuse it. Computed here (the one place that sees the allow-set) rather
     * than hard-coding knowledge of the shipped profiles. */
    {
        bool has_prctl = false, has_restrict_self = false;
        for (size_t i = 0; i < n_allowed; i++) {
            if (allowed[i] == __NR_prctl)                  has_prctl = true;
            if (allowed[i] == __NR_landlock_restrict_self) has_restrict_self = true;
        }
        atomic_store(&g_retrofit_join_permitted, has_prctl && has_restrict_self);
    }

    /* Bound: 4 (arch preamble + nr load) + 2 per allowed syscall + 1 tail
     * (default KILL). Refuse rather than overflow the fixed filter buffer. */
    enum { MAX_FILTER = 512 };
    if (n_allowed > (MAX_FILTER - 5) / 2)
        return ZCL_ERR(OS_SANDBOX_ERR_TOO_MANY_RULES,
                       "allowed set too large (%zu) for the BPF filter bound",
                       n_allowed);

    struct sock_filter filt[MAX_FILTER];
    size_t k = 0;

    sc_emit_preamble(filt, &k);

    /* For each allowed nr: if it matches, RET ALLOW; else fall through. Each
     * pair is length-independent (2 instructions), so no distant labels. */
    for (size_t i = 0; i < n_allowed; i++) {
        filt[k++] = (struct sock_filter)BPF_JUMP(
            BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)allowed[i], 0, 1);
        filt[k++] = (struct sock_filter)BPF_STMT(
            BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    }

    /* Default: KILL the whole process (fail-fast doctrine). */
    filt[k++] = (struct sock_filter)BPF_STMT(
        BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);

    /* Allow program unchanged (default KILL, full equality: no ABI guard). */
    return sc_install(filt, k);
#endif
}
#ifdef ZCL_TESTING
size_t os_sandbox_seccomp_last_len_for_testing(void) { return atomic_load(&g_last_len); }
#endif
