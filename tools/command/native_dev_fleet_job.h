/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Test-only transport seam and zero-SSH tunnel helpers for the typed fleet
 * job (native_dev_fleet_job_tunnel.c). */
#ifndef ZCL_NATIVE_DEV_FLEET_JOB_H
#define ZCL_NATIVE_DEV_FLEET_JOB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The peer's active, non-expired pairing route file, or no route at all. */
bool zcl_fleet_job_tunnel_route(const char *peer, char *route_file, size_t cap);
/* The local product binary that carries the mesh terminal connect. */
bool zcl_fleet_job_tunnel_carrier(char *out, size_t cap);
/* The terminal hub key path derived from a route file's directory. */
bool zcl_fleet_job_tunnel_key(const char *route_file, char *key, size_t cap);
/* The dedicated typed job-service key path (`job.key`) beside a route file. */
bool zcl_fleet_job_tunnel_job_key(const char *route_file, char *key, size_t cap);
/* The key path names a regular file the operator provisioned. */
bool zcl_fleet_job_tunnel_key_available(const char *key);
/* The far command as one bounded --exec JSON word. */
bool zcl_fleet_job_tunnel_exec(char *out, size_t cap, const char *slot,
                               const char *op, const char *cwd, const char *head,
                               const char *task, const char *group,
                               const char *bundle, const char *id,
                               int64_t timeout, bool no_cache);
/* SHA-256 content address of the exact commit at head in cwd. */
bool zcl_fleet_job_bundle_digest(const char *cwd, const char *head, char hex[65]);

#if defined(ZCL_TESTING)
typedef int (*zcl_fleet_job_test_transport)(const char *const argv[], char *out,
                                            size_t cap, int timeout_ms, bool *timed_out);
void zcl_fleet_job_set_test_transport(zcl_fleet_job_test_transport fn);
/* Test-only route seam: an active pairing route for peer, or none. */
typedef bool (*zcl_fleet_job_test_tunnel_route)(const char *peer, char *route_file,
                                                size_t cap);
void zcl_fleet_job_set_test_tunnel_route(zcl_fleet_job_test_tunnel_route fn);
#endif
#endif
