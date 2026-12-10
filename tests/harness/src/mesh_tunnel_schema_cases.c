/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: command-registry schema and normalization tests for
 *          dev.fleet.tunnel.{open,close,allow,deny} integer port/id fields. */
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"

#include <stdio.h>
#include <string.h>

static const struct zcl_command_spec *tun_spec(const char *path)
{
    return zcl_command_registry_find(zcl_command_catalog(), path, NULL);
}

static int tun_norm(const char *path, const char *json_text, int expect_ok)
{
    const struct zcl_command_spec *spec = tun_spec(path);
    struct json_value in;
    char why[192];
    if (!spec)
        return 1;
    json_init(&in);
    if (!json_read(&in, json_text, strlen(json_text)) || in.type != JSON_OBJ) {
        json_free(&in);
        return 1;
    }
    why[0] = '\0';
    int ok = zcl_command_registry_input_validate(spec, &in, why, sizeof why) ? 1 : 0;
    if (ok != expect_ok)
        printf("mesh_tunnel_schema %s expect=%d ok=%d why=%s\n",
               path, expect_ok, ok, why);
    json_free(&in);
    return ok == expect_ok ? 0 : 1;
}

static int tun_desc_int(const char *path, const char *key,
                        int64_t want_min, int64_t want_max)
{
    const struct zcl_command_spec *spec = tun_spec(path);
    struct zcl_command_input_descriptor d;
    if (!spec || !zcl_command_registry_input_descriptor(spec, key, &d))
        return 1;
    if (d.type != JSON_INT ||
        d.minimum != want_min || d.maximum != want_max)
        return 1;
    return 0;
}

int mesh_tunnel_schema_cases(void)
{
    static const char k_peer[] =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    char allow_ok[256], allow_zero[256], allow_hi[256], allow_str[256];
    char deny_ok[256], open_ok[256], open_bad[256];
    snprintf(allow_ok, sizeof allow_ok,
             "{\"peer\":\"%s\",\"port\":22,\"why\":\"ssh\"}", k_peer);
    snprintf(allow_zero, sizeof allow_zero,
             "{\"peer\":\"%s\",\"port\":0,\"why\":\"ssh\"}", k_peer);
    snprintf(allow_hi, sizeof allow_hi,
             "{\"peer\":\"%s\",\"port\":65536,\"why\":\"ssh\"}", k_peer);
    snprintf(allow_str, sizeof allow_str,
             "{\"peer\":\"%s\",\"port\":\"22\",\"why\":\"ssh\"}", k_peer);
    snprintf(deny_ok, sizeof deny_ok, "{\"peer\":\"%s\",\"port\":19876}", k_peer);
    snprintf(open_ok, sizeof open_ok,
             "{\"peer\":\"%s\",\"remote_port\":22,\"local_port\":0}", k_peer);
    snprintf(open_bad, sizeof open_bad,
             "{\"peer\":\"%s\",\"remote_port\":0,\"local_port\":2222}", k_peer);

    int failures = 0;
    failures += tun_norm("dev.fleet.tunnel.allow", allow_ok, 1);
    failures += tun_norm("dev.fleet.tunnel.allow",
                         "{\"peer\":\"alpha.z23\",\"port\":22,\"why\":\"ssh\"}", 1);
    failures += tun_norm("dev.fleet.tunnel.allow", allow_zero, 0);
    failures += tun_norm("dev.fleet.tunnel.allow", allow_hi, 0);
    failures += tun_norm("dev.fleet.tunnel.allow", allow_str, 0);
    failures += tun_norm("dev.fleet.tunnel.deny", deny_ok, 1);
    failures += tun_norm("dev.fleet.tunnel.deny",
                         "{\"peer\":\"alpha.z23\",\"port\":19876}", 1);
    failures += tun_norm("dev.fleet.tunnel.open", open_ok, 1);
    failures += tun_norm("dev.fleet.tunnel.open",
                         "{\"peer\":\"alpha.z23\",\"remote_port\":22,\"local_port\":0}", 1);
    failures += tun_norm("dev.fleet.tunnel.open", open_bad, 0);
    failures += tun_norm("dev.fleet.tunnel.close", "{\"tunnel_id\":1}", 1);
    failures += tun_norm("dev.fleet.tunnel.close", "{\"tunnel_id\":0}", 0);
    failures += tun_norm("dev.fleet.tunnel.close", "{\"tunnel_id\":\"1\"}", 0);

    failures += tun_desc_int("dev.fleet.tunnel.allow", "port", 1, 65535);
    failures += tun_desc_int("dev.fleet.tunnel.deny", "port", 1, 65535);
    failures += tun_desc_int("dev.fleet.tunnel.open", "remote_port", 1, 65535);
    failures += tun_desc_int("dev.fleet.tunnel.open", "local_port", 0, 65535);
    failures += tun_desc_int("dev.fleet.tunnel.close", "tunnel_id", 1, INT64_MAX);
    return failures;
}
