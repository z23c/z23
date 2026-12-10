/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Per-key input value bounds, split out of command_registry.c so that file
 * stays under its recorded file-size-ceiling baseline. Behaviour is
 * unchanged: same functions, same constants (now shared via
 * kernel/command_registry.h so this file and command_registry.c's
 * validator cannot drift apart), same logic, different translation unit.
 *
 * WHY THE DEFAULT IS 4096, AND WHAT IT PROTECTS. The default branch of
 * zcl_command_registry_input_validate() (command_registry_input_validate.c)
 * types every key the chain does not name as a string and refuses one
 * longer than ZCL_COMMAND_INPUT_STR_MAX. That number is not protecting a parser
 * (platform/modules/json bounds nesting depth, not string length), a log
 * line (no dispatch path logs an input value), or the reply frame (replies
 * are built from handler output, never echoed input). It is the "no input
 * key is unbounded" floor: it caps how much a caller can make the process
 * hold and hash for ONE argument, and it keeps a typical document inside
 * the shared command frame. It is a property of the DEFAULT — of not
 * knowing what the key carries — not a property of any key.
 *
 * So it is exactly wrong for a key whose value is a hex-encoded wire object
 * that already has a published maximum. A package manifest is bounded by
 * VCS_PACKAGE_MANIFEST_MAX_WIRE_BYTES (1 MiB); hex doubles that to 2 MiB of
 * characters. Capping it at 4096 capped a publishable manifest at ~2 KB of
 * wire — roughly three files — so `zcode package publish` worked only for
 * toy packages. Raising the default instead would hand every other key the
 * same 2 MiB, which is the opposite of a bound.
 *
 * Each entry below is DERIVED from the constant that already governs that
 * key's wire, doubled for hex. This function is the single source of truth
 * for "how long may this key be": the validator calls it (it is not
 * restated inline anywhere) and zcl_command_registry_input_budget_bytes()
 * calls it to size the read frame, so validator and reader cannot drift
 * apart. */

#include "command_registry_internal.h"

/* Included for the *_MAX_WIRE_BYTES constants only — no contexts/commons/modules/vcs symbol is
 * referenced, so this adds no link edge. The include is what makes the
 * package input bounds below DERIVED rather than restated: change a wire's
 * own limit and the input validator follows it in the same build. */
#include "vcs/package_manifest.h"
#include "vcs/package_recipe.h"
#include "vcs/package_release.h"
#include "session/fleet_board_proto.h"

#include <string.h>

/* Preview dimensions are integers in both discovery and dispatch. */
static bool command_registry_preview_descriptor(
    const struct zcl_command_spec *spec, const char *key,
    struct zcl_command_input_descriptor *out)
{
    if (strcmp(spec->path, "app.run.preview") ||
        (strcmp(key, "width") && strcmp(key, "height")))
        return false;
    out->type = JSON_INT;
    out->minimum = 1;
    out->maximum = 2048;
    out->allows_string = false;
    return true;
}

/* Fleet leaf shapes not covered by the general type tables. */
static bool command_registry_fleet_descriptor(
    const struct zcl_command_spec *spec, const char *key,
    struct zcl_command_input_descriptor *out)
{
    if (!strcmp(spec->path, "dev.fleet.job")) {
        if (!strcmp(key, "require_gpu") || !strcmp(key, "include_local")) {
            out->type = JSON_BOOL;
            return true;
        }
        if (!strcmp(key, "min_vram_mb")) {
            out->type = JSON_INT;
            out->minimum = 0;
            out->maximum = 1048576;
            return true;
        }
    }
    if (strcmp(spec->path, "fleet.link.route") != 0)
        return false;
    if (!strcmp(key, "paired") || !strcmp(key, "join_in_progress")) {
        out->type = JSON_BOOL;
        return true;
    }
    if (!strcmp(key, "now_ms")) {
        out->type = JSON_INT;
        out->minimum = 1;
        out->maximum = INT64_MAX;
        return true;
    }
    if (!strcmp(key, "samples")) {
        out->type = JSON_ARR;
        out->object_items = true;
        out->allows_string = true;
        out->min_items = 0;
        out->max_items = 32;
        out->max_bytes = ZCL_COMMAND_INPUT_STR_MAX;
        return true;
    }
    return false;
}

static bool command_registry_fanout_descriptor(
    const struct zcl_command_spec *spec, const char *key,
    struct zcl_command_input_descriptor *out)
{
    if (strcmp(spec->path, "dev.fleet.fanout"))
        return false;
    bool tasks = !strcmp(key, "tasks");
    if (!tasks && strcmp(key, "machines_json"))
        return false;
    out->type = JSON_ARR;
    out->object_items = true;
    out->allows_string = true;
    out->min_items = 1;
    out->max_items = tasks ? 256 : 32;
    out->max_bytes = tasks ? 8191 : 16384;
    return true;
}

/* Leaf-scoped descriptor specials that predate the general type tables. */
/* The string-or-object leaves: one descriptor admitting either shape of the
 * same document at one bound. dev.land.check_offer takes its offer JSON as
 * an object or the verbatim text; ops.api `body` arrives as a JSON object
 * through --input or as the JSON text through --body. */
static bool command_registry_object_or_string_descriptor(
    const struct zcl_command_spec *spec, const char *key,
    struct zcl_command_input_descriptor *out)
{
    if ((!strcmp(spec->path, "dev.land.check_offer") && !strcmp(key, "offer")) ||
        (!strcmp(spec->path, "ops.api") && !strcmp(key, "body"))) {
        out->type = JSON_OBJ;
        out->allows_string = true;
        out->max_bytes = zcl_command_registry_input_str_max(key);
        return true;
    }
    return false;
}

bool command_registry_leaf_special_descriptor(const struct zcl_command_spec *spec,
    const char *key, struct zcl_command_input_descriptor *out)
{
    if (command_registry_fleet_descriptor(spec, key, out))
        return true;
    if (command_registry_object_or_string_descriptor(spec, key, out))
        return true;
    if ((!strcmp(spec->path, "fleet.steer.evidence") && !strcmp(key, "owner_receipt")) ||
        (!strcmp(spec->path, "discover.validate") && !strcmp(key, "example"))) {
        out->type = JSON_OBJ; return true;
    }
    if ((!strcmp(spec->path, "ops.slot.install") && !strcmp(key, "release")) ||
        (!strcmp(spec->path, "app.library") && !strcmp(key, "datadir")) ||
        (!strcmp(spec->path, "ops.host.gc") && !strcmp(key, "epoch"))) {
        out->type = JSON_STR; out->max_bytes = zcl_command_registry_input_str_max(key); return true;
    }
    return command_registry_preview_descriptor(spec, key, out) ||
           command_registry_fanout_descriptor(spec, key, out) ||
           command_registry_mcp_telemetry_descriptor(spec, key, out);
}

/* Match the node inbox RPC's numeric transport bounds. Caller zeroes out. */
bool command_registry_board_inbox_descriptor(const struct zcl_command_spec *spec,
    const char *key, struct zcl_command_input_descriptor *out)
{
    if (strcmp(spec->path, "fleet.board.inbox") && strcmp(spec->path, "fleet.board.wait")) return false;
    if (!strcmp(key, "text_max")) {
        out->maximum = FLEET_BOARD_TEXT_MAX;
        /* The native handler has always coerced bounded decimal strings. */
        out->allows_string = true;
        out->max_bytes = zcl_command_registry_input_str_max(key);
    } else if (!strcmp(key, "limit")) {
        out->minimum = 1; out->maximum = FLEET_BOARD_INBOX_ROWS_MAX;
    } else if (!strcmp(key, "after")) {
        out->maximum = INT64_MAX;
    } else return false;
    out->type = JSON_INT;
    return true;
}

size_t zcl_command_registry_input_str_max(const char *key)
{
    if (!key || !key[0])
        return ZCL_COMMAND_INPUT_STR_MAX;
    /* Hex of a canonical package-release envelope (zcode.package.publish.*). */
    if (strcmp(key, "release_hex") == 0)
        return 2u * (size_t)VCS_PACKAGE_RELEASE_MAX_WIRE_BYTES;
    /* Hex of a content.v2 package manifest — the key that made this whole
     * bound load-bearing: one entry per file, up to VCS_PACKAGE_MAX_FILES. */
    if (strcmp(key, "manifest_hex") == 0)
        return 2u * (size_t)VCS_PACKAGE_MANIFEST_MAX_WIRE_BYTES;
    /* Hex of a declarative build recipe (zcode.package.recipe wire). */
    if (strcmp(key, "recipe_hex") == 0)
        return 2u * (size_t)VCS_PACKAGE_RECIPE_MAX_WIRE_BYTES;
    /* Hex of one fleet steer deliver chunk (fleet.steer.deliver): the
     * quarantine inbox's FSI_CHUNK, 16384 bytes. A number, not that header:
     * this file includes none under tools/. test_command_input_bounds.c
     * holds the two equal, and under the default bound the registry refused
     * every file over 2048 bytes before the handler that decodes them. */
    if (strcmp(key, "data_hex") == 0)
        return 2u * 16384u;
    /* Canonical hex of the bounded inline c23_corpus_checkpoint.v1 read.
     * The static verifier derives its wire and shard ceilings by querying
     * this same rule, so the transport can neither truncate an admitted
     * checkpoint nor silently widen the handler. */
    if (strcmp(key, "checkpoint") == 0)
        return ZCL_COMMAND_MAX_INPUT;
    /* Canonical hex of the bounded inline c23_corpus_shard.v1 read. */
    if (strcmp(key, "shard") == 0)
        return ZCL_COMMAND_MAX_INPUT;
    /* lab.run stdin, lab.test cases text, lab.check either: 64 KiB input. */
    if (strcmp(key, "stdin") == 0 || strcmp(key, "cases") == 0)
        return 64u * 1024u;
    /* ops.api `body`: one JSON request body (string form on --body, object
     * form in --input) for the node REST client, the same 64 KiB the
     * handler's own ZA_BODY_MAX admits; both spellings of the input must
     * accept the same document, so the flag and the --input budget share
     * this one bound. A number, not a tools/ header: this file includes
     * none under tools/. */
    if (strcmp(key, "body") == 0)
        return 64u * 1024u;
    /* lab.run, lab.test, lab.live and lab.check `source`: one C23 translation
     * unit as text, the same 256 KiB a file may occupy (tools/command/lab.h
     * LAB_SRC_MAX). A number, not that header: this file includes none under
     * tools/. test_lab.c holds the two equal. dev.hotswap.probe admits the
     * same key for replacement bytes of one swappable source, at the same
     * bound; lab.promote stays file-only. */
    if (strcmp(key, "source") == 0)
        return 256u * 1024u;
    /* transaction_controller.c uses a 2,000,000-byte canonical transaction
     * buffer for create/sign. Hex doubles the wire size. */
    if (strcmp(key, "raw_hex") == 0)
        return 4000000u;
    return ZCL_COMMAND_INPUT_STR_MAX;
}

/* Bytes one JSON member costs at its bound: `"key":<value>,`. Strings add
 * two quotes; the trailing comma is charged to every member (one member
 * overpays by a byte, which is slack, not drift). */
/* The keys whose value is a list of bounded paths — files, paths and
 * requested — charged the list's bound; 0 for any other key. */
static size_t input_path_list_max(const char *key, size_t key_len)
{
    if ((key_len == 5 && memcmp(key, "files", 5) == 0) ||
        (key_len == 5 && memcmp(key, "paths", 5) == 0) ||
        (key_len == 9 && memcmp(key, "requested", 9) == 0))
        return 2u + ZCL_COMMAND_INPUT_FILES_MAX_ITEMS *
                    (ZCL_COMMAND_INPUT_FILES_PATH_MAX + 3u);
    return 0;
}

static size_t input_member_budget(const char *key, size_t key_len)
{
    size_t value_max = input_path_list_max(key, key_len);
    if (!value_max) {
        if ((key_len == 7 && memcmp(key, "effects", 7) == 0) ||
            (key_len == 6 && memcmp(key, "inputs", 6) == 0) ||
            (key_len == 7 && memcmp(key, "outputs", 7) == 0) ||
            (key_len == 7 && memcmp(key, "prevtxs", 7) == 0))
            value_max = ZCL_COMMAND_MAX_INPUT;
        /* dev.hotswap.probe `edits`: the change that makes a source's bytes,
         * so an agent sends the delta and not the translation unit: up to 32
         * objects of a find (4096 bytes) and a replace (16384 bytes), each
         * byte charged its worst-case six JSON escape bytes (the app.edit
         * rule), and each object its two keys, its optional line number and
         * punctuation (64 bytes: room for a 19-digit line). Numbers, not
         * tools/command/source_edits.h: this file includes none under tools/.
         * test_dev_platform.c's registry gate holds them equal. */
        else if (key_len == 5 && memcmp(key, "edits", 5) == 0)
            value_max = 2u + 32u * (6u * (4096u + 16384u) + 64u);
        else
            value_max = 2u + zcl_command_registry_input_str_max(key);
    }
    return key_len + 4u + value_max;
}

/* Mirror the resident manifest wire bounds without importing service-layer code. */
bool command_registry_confined_descriptor(const struct zcl_command_spec *spec,
    const char *key, struct zcl_command_input_descriptor *out)
{
    static const char *const limits[] = {
        "as_bytes", "cpu_seconds", "nproc", "nofile", "fsize_bytes"
    };
    if (strcmp(spec->path, "app.run.confined")) return false;
    bool args = !strcmp(key, "args");
    if (args || !strcmp(key, "read_paths") || !strcmp(key, "write_paths")) {
        out->type = JSON_ARR;
        out->max_items = 8;
        out->item_max_bytes = args ? ZCL_COMMAND_INPUT_STR_MAX : 1023;
        out->allows_empty_items = args;
        return true;
    }
    bool timeout = !strcmp(key, "timeout_ms");
    if (!timeout && !command_registry_key_in_set(key, limits, sizeof(limits) / sizeof(limits[0])))
        return false;
    out->type = JSON_INT;
    out->minimum = timeout ? 1 : 0;
    out->maximum = timeout ? 600000 : INT64_MAX;
    return true;
}

/* Account for JSON escaping when a confined manifest carries full argv and
 * filesystem grants. The descriptor also governs discovery and validation. */
static size_t confined_member_budget(const struct zcl_command_spec *spec,
                                     const char *key, size_t key_len)
{
    struct zcl_command_input_descriptor d;
    size_t bytes = 2u + 6u * zcl_command_registry_input_str_max(key);
    if (zcl_command_registry_input_descriptor(spec, key, &d)) {
        if (d.type == JSON_ARR)
            bytes = 2u + d.max_items * (6u * d.item_max_bytes + 3u);
        else if (d.type == JSON_INT || d.type == JSON_BOOL)
            bytes = 20u;
    }
    return key_len + 4u + bytes;
}

static size_t input_special_budget(
    const struct zcl_command_spec *spec)
{
    /* app.edit has eight fields: bounded replacement plus seven metadata
     * fields. Charge worst-case JSON escaping, including metadata, without
     * changing the generic default or any transport's separate frame cap. */
    if (spec && spec->path && !strcmp(spec->path, "app.edit"))
        return 6u * (ZCL_COMMAND_APP_EDIT_CONTENT_MAX +
            7u * ZCL_COMMAND_INPUT_STR_MAX) + 1024u;
    /* Both wiki-write leaves admit a signed 16KiB UTF-8 body. Each input
     * byte can become six JSON escape bytes; metadata uses the codec's
     * existing bounded fields, with slack for the credential and syntax.
     * Other leaves retain their existing input bounds. */
    if (spec && spec->path && (!strcmp(spec->path, "fleet.steer.wiki-write") ||
                              !strcmp(spec->path, "fleet.board.post") ||
                              !strcmp(spec->path, "fleet.wiki.write")))
        return 6u * (FLEET_BOARD_WIKI_TEXT_MAX + FLEET_BOARD_TITLE_MAX +
            FLEET_BOARD_SLUG_MAX + FLEET_BOARD_AGENT_MAX + FLEET_BOARD_RECEIPT_MAX) + 1024u;
    return 0;
}

size_t zcl_command_registry_input_budget_bytes(
    const struct zcl_command_spec *spec)
{
    size_t special = input_special_budget(spec);
    if (special) return special;
    bool confined = spec && spec->path && !strcmp(spec->path, "app.run.confined");
    size_t total = 3; /* '{', '}', NUL */
    const char *csv = spec ? spec->input_keys : NULL;
    char token[128];
    while (csv && *csv) {
        const char *end = strchr(csv, ',');
        size_t len = end ? (size_t)(end - csv) : strlen(csv);
        if (len > 0 && len < sizeof(token)) {
            memcpy(token, csv, len);
            token[len] = 0;
            total += confined ? confined_member_budget(spec, token, len) : input_member_budget(token, len);
        }
        if (!end)
            break;
        csv = end + 1;
    }
    /* Floor, never ceiling: a leaf whose keys are all small keeps the frame
     * it has always had, so this change can only widen, never tighten. */
    return total < ZCL_COMMAND_MAX_INPUT ? ZCL_COMMAND_MAX_INPUT : total;
}
