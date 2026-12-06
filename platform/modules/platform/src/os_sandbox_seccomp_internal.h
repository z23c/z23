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

/* True once a seccomp filter is in force in this process, installed by ANY
 * mechanism (TSYNC or prctl). os_sandbox_unconfined() treats this as one
 * of the enforcement mechanisms that make a process confined. Defined in
 * os_sandbox_seccomp_linux.c. */
bool os_sandbox_internal_seccomp_filter_installed(void);
#endif

#endif
