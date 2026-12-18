/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: command-registry normalizer accepts harvest, feed, and
 *          wallet.db string and bool flags. */
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"

#include <stdio.h>
#include <string.h>

static const struct zcl_command_spec *norm_spec(const char *path)
{
    return zcl_command_registry_find(zcl_command_catalog(), path, NULL);
}

static int norm_check(const char *path, const char *text, int accept)
{
    const struct zcl_command_spec *spec = norm_spec(path);
    struct json_value in;
    char why[192];
    int ok;
    if (!spec) return 1;
    json_init(&in);
    if (!json_read(&in, text, strlen(text)) || in.type != JSON_OBJ) {
        json_free(&in);
        return 1;
    }
    why[0] = '\0';
    ok = zcl_command_registry_input_validate(spec, &in, why, sizeof why) ? 1 : 0;
    if (ok != accept)
        printf("norm %s accept=%d ok=%d why=%s\n", path, accept, ok, why);
    json_free(&in);
    return ok == accept ? 0 : 1;
}

static int norm_type(const char *path, const char *key, enum json_type want)
{
    const struct zcl_command_spec *spec = norm_spec(path);
    struct zcl_command_input_descriptor d;
    if (!spec) return 1;
    if (!zcl_command_registry_input_descriptor(spec, key, &d)) return 1;
    if (d.type != want) return 1;
    return 0;
}

static int norm_bool(const char *path, const char *key, int want)
{
    const struct zcl_command_spec *spec = norm_spec(path);
    int got;
    if (!spec) return 1;
    got = zcl_command_registry_input_key_is_boolean(spec, key) ? 1 : 0;
    return got == want ? 0 : 1;
}

int contrib_harvest_norm_cases(void)
{
    static const char sha[] = "0123456789abcdef0123456789abcdef01234567";
    char feed[160];
    int n;
    int failures = 0;
    n = snprintf(feed, sizeof feed,
                 "{\"base_commit\":\"%s\",\"ttl_s\":300,\"target_open\":2}",
                 sha);
    if (n < 0 || (size_t)n >= sizeof feed) return 1;
    failures += norm_check("dev.fleet.contrib.harvest",
                           "{\"repo_root\":\"/some/path\",\"max_cards\":3}", 1);
    failures += norm_check("dev.fleet.contrib.harvest",
                           "{\"repo_root\":1}", 0);
    failures += norm_check("dev.fleet.contrib.feed", feed, 1);
    failures += norm_check("dev.fleet.contrib.feed",
                           "{\"base_commit\":40}", 0);
    failures += norm_check("core.wallet.db.extract",
                           "{\"datadir\":\"/z23/wallet-home\",\"verify\":true}",
                           1);
    failures += norm_check("core.wallet.db.extract",
                           "{\"datadir\":\"/z23/wallet-home\",\"verify\":false}",
                           1);
    failures += norm_check("core.wallet.db.verify",
                           "{\"datadir\":\"/z23/wallet-home\"}", 1);
    failures += norm_check("core.wallet.db.extract",
                           "{\"verify\":\"yes\"}", 0);
    failures += norm_type("dev.fleet.contrib.harvest", "repo_root", JSON_STR);
    failures += norm_type("dev.fleet.contrib.feed", "base_commit", JSON_STR);
    failures += norm_type("core.wallet.db.extract", "datadir", JSON_STR);
    failures += norm_type("core.wallet.db.extract", "verify", JSON_BOOL);
    failures += norm_type("dev.fleet.contrib.harvest", "max_cards", JSON_INT);
    failures += norm_bool("core.wallet.db.extract", "verify", 1);
    failures += norm_bool("core.wallet.db.extract", "datadir", 0);
    if (failures)
        printf("contrib_harvest_norm_cases: %d FAILED\n", failures);
    else
        printf("contrib_harvest_norm_cases: all passed\n");
    return failures;
}
