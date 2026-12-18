/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Linux-only seam between the seccomp-bpf filter compiler
 * (os_sandbox_seccomp_linux.c) and the confinement witness that lives in
 * os_sandbox_linux.c. The compiler owns the install-method record; this
 * call lets the general backend's unconfined verdict see it without
 * sharing file-scope state. Declares nothing elsewhere. */
#ifndef ZCL_PLATFORM_OS_SANDBOX_SECCOMP_INTERNAL_H
#define ZCL_PLATFORM_OS_SANDBOX_SECCOMP_INTERNAL_H

#if defined(__linux__)
#include "platform/os_sandbox.h"

#if __has_include(<linux/audit.h>)
#include <linux/audit.h>

#if defined(__x86_64__)
#define ZCL_SECCOMP_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define ZCL_SECCOMP_AUDIT_ARCH AUDIT_ARCH_AARCH64
#elif defined(__riscv) && __riscv_xlen == 64 && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#ifndef AUDIT_ARCH_RISCV64
#define AUDIT_ARCH_RISCV64 (EM_RISCV | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE)
#endif
#define ZCL_SECCOMP_AUDIT_ARCH AUDIT_ARCH_RISCV64
#else
#error "Unsupported Linux seccomp audit architecture"
#endif
#endif

/* True once a seccomp filter is in force in this process, installed by ANY
 * mechanism (TSYNC or prctl). os_sandbox_unconfined() treats this as one
 * of the enforcement mechanisms that make a process confined. Defined in
 * os_sandbox_seccomp_linux.c. */
bool os_sandbox_internal_seccomp_filter_installed(void);
#endif

#endif
