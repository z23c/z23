/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: durable landing width and pinned speculative proof assignments. */
#include "dev_land_spec_runner.h"
#include "../command/native_dev_land_internal.h"
#include "../command/native_dev_land_remote_shared.h"
#include "base/hex.h"
#include "json/json.h"
#include "platform/private_file.h"
#include "platform/rng.h"

#include <stdio.h>
#include <string.h>

#define DL_WIDTH_FILE "config.json"
#define DL_WIDTH_FORMAT "{\"train_width\":%zu}\n"

size_t dl_train_width_parse(const char *text)
{
    size_t width = 0;
    if (!text || *text < '1' || *text > '9') return 0;
    for (; *text; text++) {
        if (*text < '0' || *text > '9') return 0;
        width = width * 10 + (size_t)(*text - '0');
        if (width > DL_TRAIN_MAX) return 0;
    }
    return width;
}

static size_t dl_width_decode(const char *text)
{
    const char prefix[] = "{\"train_width\":";
    if (strncmp(text, prefix, sizeof(prefix) - 1) != 0) return 0;
    const char *number = text + sizeof(prefix) - 1;
    size_t digits = strspn(number, "0123456789");
    char width[4] = {0};
    if (!digits || digits >= sizeof(width) || strcmp(number + digits, "}\n") != 0)
        return 0;
    memcpy(width, number, digits);
    return dl_train_width_parse(width);
}

size_t dl_spec_width_load(const char *land)
{
    char path[4192], text[48] = {0};
    struct platform_private_file file;
    uint64_t size = 0;
    if ((size_t)snprintf(path, sizeof(path), "%s/" DL_WIDTH_FILE, land) >= sizeof(path))
        return 0;
    platform_private_file_init(&file);
    bool ok = platform_private_file_open_observation(path, &file) &&
        platform_private_file_validate_owner_private(&file) &&
        platform_private_file_size(&file, &size) && size < sizeof(text) &&
        platform_private_file_read_at(&file, text, (size_t)size, 0) &&
        !memchr(text, 0, (size_t)size);
    platform_private_file_close(&file);
    return ok ? dl_width_decode(text) : 0;
}

bool dl_spec_width_store(const char *land, size_t width)
{
    char text[48], leaf[56], hex[33];
    uint8_t random[16];
    struct platform_private_staging stage;
    if (width < 1 || width > DL_TRAIN_MAX) return false;
    if (dl_spec_width_load(land) == width) return true;
    if (!rng_host_fill(random, sizeof(random))) return false;
    zcl_hex_encode(random, sizeof(random), hex);
    (void)snprintf(leaf, sizeof(leaf), ".config-%s.tmp", hex);
    int n = snprintf(text, sizeof(text), DL_WIDTH_FORMAT, width);
    if (n <= 0 || (size_t)n >= sizeof(text)) return false;
    platform_private_staging_init(&stage);
    if (!platform_private_staging_create(&stage, land, leaf)) return false;
    bool ok = platform_private_file_validate_owner_private(&stage.file) &&
        platform_private_file_write_at(&stage.file, text, (size_t)n, 0) &&
        platform_private_staging_replace(&stage, DL_WIDTH_FILE);
    if (!ok) (void)platform_private_staging_retire(&stage);
    platform_private_staging_close(&stage);
    return ok;
}

static const char *const dl_remote_pin_keys[] = {
    "repository", "destination", "source_id", "signer_pubkey", "source_root",
    "source_cas_root", "changed_set_root", "impact_policy_root"
};

static bool dl_spec_hex_pin(const char *text)
{
    uint8_t bytes[32];
    return text && strlen(text) == 64 && zcl_hex_decode_lower(text, bytes, sizeof(bytes));
}

static bool dl_spec_remote_path(const char *path)
{
    return path && path[0] == '/' && zcl_dlr_arg_ok(path, true);
}

static bool dl_spec_remote_pins(const struct json_value *pins)
{
    size_t count = sizeof(dl_remote_pin_keys) / sizeof(dl_remote_pin_keys[0]);
    if (!pins || pins->type != JSON_OBJ || json_size(pins) != count) return false;
    for (size_t i = 0; i < count; i++) {
        const char *value = json_get_str(json_get(pins, dl_remote_pin_keys[i]));
        if (i < 2 ? !dl_spec_remote_path(value) : !dl_spec_hex_pin(value)) return false;
        if (i > 2 && strspn(value, "0") == 64) return false;
    }
    return true;
}

bool dl_spec_remote_plan(const struct json_value *pins,
                         const struct json_value *bundle, const char *local,
                         const char *base, const char *tree,
                         struct json_value *out)
{
    const char *path = json_get_str(json_get(bundle, "bundle"));
    const char *offer = json_get_str(json_get(bundle, "offer"));
    const char *hash = json_get_str(json_get(bundle, "bundle_sha256"));
    if (!path[0] || !offer[0] || !dl_spec_hex_pin(hash)) return false;
    struct json_value plan, input;
    json_init(&plan);
    json_init(&input);
    json_set_object(&plan);
    json_set_object(&input);
    bool ok = json_push_kv_str(&input, "operation", "execute") &&
        json_push_kv_str(&input, "local_commit", local) &&
        json_push_kv_str(&input, "remote_base", base) &&
        json_push_kv_str(&input, "git_tree", tree) &&
        json_push_kv_str(&input, "bundle", path) &&
        json_push_kv_str(&input, "offer", offer) &&
        json_push_kv_str(&input, "bundle_sha256", hash);
    for (size_t i = 0; ok && i < json_size(pins); i++)
        ok = json_push_kv(&input, pins->keys[i], json_at(pins, i));
    ok = ok && json_push_kv_str(&plan, "command", "dev.proof.remote") &&
        json_push_kv(&plan, "input", &input) &&
        json_push_kv(out, "remote_plan", &plan);
    json_free(&input);
    json_free(&plan);
    return ok;
}

bool dl_spec_dispatch_input(struct dl_spec_args *args, const struct json_value *pins,
                            struct zcl_command_reply *reply)
{
    if (!pins) return true;
    if (args->bundle_out && !args->width && !args->forecast_seq &&
        dl_spec_remote_pins(pins)) {
        args->remote_pins = pins;
        return true;
    }
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
        "BAD_INPUT", "speculate", false, false,
        "remote_pins requires bundle_out, all independent pins and driver train width",
        "input.remote_pins");
    return false;
}
