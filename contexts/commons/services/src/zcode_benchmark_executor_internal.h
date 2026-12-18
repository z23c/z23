/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Private helpers shared by the confined runner and its canaries. */

#ifndef ZCL_SERVICES_ZCODE_BENCHMARK_EXECUTOR_INTERNAL_H
#define ZCL_SERVICES_ZCODE_BENCHMARK_EXECUTOR_INTERNAL_H

#include <sys/types.h>
#include <stdint.h>

/* Consumes the read end and reaps the child on every path. */
struct zcl_result zcode_bench_receive(pid_t pid, int fd, int64_t deadline,
                                      uint64_t measured, uint64_t *samples);
int zcode_bench_open_dir(const char *path, bool create);
bool zcode_bench_child_init(int dir, int report, pid_t parent);
typedef int (*zcode_bench_canary_fn)(const char *);
struct zcl_result zcode_bench_run_canary(int dir, zcode_bench_canary_fn fn,
                                         int64_t deadline, int *status);
int zcode_bench_canary_fs(const char *bench_dir,
                         int (*open_tmp)(int, const char *, int, ...),
                         int (*remove_probe)(int, const char *, int));
struct zcl_result zcode_bench_check_dir(int dir);
struct zcl_result zcode_bench_wait(pid_t pid, int64_t deadline, int *status);

#define EXEC_PATH_MAX 4096

#endif /* ZCL_SERVICES_ZCODE_BENCHMARK_EXECUTOR_INTERNAL_H */
