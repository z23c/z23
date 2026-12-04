/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Name the physical authority room that owns one source path. */

#include "command/native_command.h"

#include "codeindex/codeindex.h"
#include "codeindex/codeindex_context.h"
#include "json/json.h"
#include "platform/file_metadata.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* `exists` means tracked-or-on-disk: the path appears in the current verified
 * code-index generation OR the platform metadata boundary finds an object at
 * <root>/<path>. The index is the authority for indexed source; the metadata
 * check covers paths outside the maintained source roots (docs prose,
 * fixtures, generated files) without exposing POSIX path APIs on Windows. */
static const char *owner_source_root(
    const struct zcl_command_request *request)
{
    if (request && request->context && request->context->source_root &&
        request->context->source_root[0])
        return request->context->source_root;
    const char *root = getenv("ZCL_DEV_SOURCE_ROOT");
    return root && root[0] ? root : ".";
}

static const char *owner_str(const struct zcl_command_request *request,
                             const char *key)
{
    const char *v = json_get_str(json_get(request->input, key));
    return (v && v[0]) ? v : NULL;
}

static bool owner_on_disk(const char *root, const char *path)
{
    char full[4096];
    int n = snprintf(full, sizeof(full), "%s/%s", root, path);
    if (n <= 0 || (size_t)n >= sizeof(full))
        return false;
    enum platform_file_shape shape = platform_file_shape_read(full);
    return shape != PLATFORM_FILE_SHAPE_MISSING &&
           shape != PLATFORM_FILE_SHAPE_UNREADABLE;
}

/* The first path component is the physical authority room (core/, engine/,
 * contexts/<feature>/, cognition/, platform/, tools/, tests/, docs/, ...). */
static void owner_authority(const char *path, char *out, size_t out_size)
{
    const char *slash = strchr(path, '/');
    size_t length = slash ? (size_t)(slash - path) : strlen(path);
    if (length == 0 || length >= out_size) {
        (void)snprintf(out, out_size, "%s", "");
        return;
    }
    (void)snprintf(out, out_size, "%.*s", (int)length, path);
}

/* The nearest owning module directory: the path prefix through the component
 * after the LAST "modules/" segment (e.g. "contexts/wallet/modules/wallet").
 * "" when the path sits under no modules/ directory. */
static void owner_module(const char *path, char *out, size_t out_size)
{
    out[0] = '\0';
    const char *last = NULL;
    for (const char *p = strstr(path, "/modules/"); p;
         p = strstr(p + 1, "/modules/"))
        last = p;
    const char *name = last ? last + strlen("/modules/")
        : (strncmp(path, "modules/", strlen("modules/")) == 0
               ? path + strlen("modules/") : NULL);
    if (!name) return;
    const char *slash = strchr(name, '/');
    if (!slash || slash == name) return;
    size_t length = (size_t)(slash - path);
    if (length >= out_size) return;
    (void)snprintf(out, out_size, "%.*s", (int)length, path);
}

/* Group purpose joins the public group hierarchy, matching code.map: the
 * purpose line of the indexed row's group, "" when the path is unindexed or
 * its group is absent from the hierarchy. */
static void owner_group_purpose(struct codeindex *index,
                                const struct ci_file *row, bool found,
                                char *out, size_t out_size)
{
    out[0] = '\0';
    if (!found) return;
    static struct ci_group groups[512];
    int group_count = codeindex_groups(index, groups, 512);
    for (int i = 0; i < group_count; i++) {
        if (strcmp(groups[i].path, row->group) == 0) {
            (void)snprintf(out, out_size, "%s", groups[i].purpose);
            break;
        }
    }
}

/* The one-line verdict summary a reviewer reads first: shape, owning group,
 * and whether consensus-sealing applies. */
static void owner_summarize(bool found, bool exists, bool sealed,
                            const struct ci_context_assignment *assignment,
                            const char *authority, const struct ci_file *row,
                            const char *group_purpose,
                            char *out, size_t out_size)
{
    if (found) {
        (void)snprintf(out, out_size,
                       "%s (shape: %s); group %s%s%s; sealed=%s",
                       assignment->context[0] ? assignment->context
                                              : authority,
                       assignment->shape, row->group,
                       group_purpose[0] ? " — " : "", group_purpose,
                       sealed ? "yes (consensus-sealed; edits need the unseal ritual)"
                              : "no");
    } else {
        (void)snprintf(out, out_size,
                       "UNOWNED: not in the code index%s; authority by path is "
                       "%s/; sealed=%s",
                       exists ? " but present on disk" : " and not on disk",
                       authority, sealed ? "yes" : "no");
    }
}

void zcl_native_handle_code_owner(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    const char *path = owner_str(request, "path");
    if (!path) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "MISSING_PATH",
                               "normalize", false, false,
                               "Choose a file to look up: set `path` to its "
                               "path from the checkout root, for example "
                               "tools/command/native_code_owner_command.c.", "");
        return;
    }

    const char *root = owner_source_root(request);
    struct codeindex *index = codeindex_open_source_view(root);
    if (!index) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "CODEINDEX_OPEN",
                               "measure", true, false,
                               "The source index could not be opened or "
                               "rebuilt. Check that the checkout root exists "
                               "and you have permission to read its source "
                               "files and write its .codeindex directory.",
                               root);
        return;
    }

    struct ci_file row;
    bool found = false;
    if (!codeindex_file(index, path, &row, &found)) {
        codeindex_close(index);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "INDEX_LOOKUP",
                               "measure", false, false,
                               "The source index could not look up this path. "
                               "Try code owner again; if it still fails, "
                               "check that the checkout and its index are "
                               "accessible.", path);
        return;
    }

    char group_purpose[160];
    owner_group_purpose(index, &row, found, group_purpose,
                        sizeof(group_purpose));
    codeindex_close(index);

    bool exists = found || owner_on_disk(root, path);
    bool sealed = strncmp(path, "core/", 5) == 0;

    struct ci_context_assignment assignment;
    (void)codeindex_context_classify(path, &assignment);

    char authority[64];
    owner_authority(path, authority, sizeof(authority));
    char module[256];
    owner_module(path, module, sizeof(module));

    const char *verdict = found ? "OWNED" : "UNOWNED";
    char summary[320];
    owner_summarize(found, exists, sealed, &assignment, authority, &row,
                    group_purpose, summary, sizeof(summary));

    (void)json_push_kv_str(&reply->data, "path", path);
    (void)json_push_kv_bool(&reply->data, "exists", exists);
    (void)json_push_kv_str(&reply->data, "verdict", verdict);
    (void)json_push_kv_str(&reply->data, "authority", authority);
    (void)json_push_kv_bool(&reply->data, "sealed", sealed);
    (void)json_push_kv_str(&reply->data, "context", assignment.context);
    (void)json_push_kv_str(&reply->data, "shape", assignment.shape);
    (void)json_push_kv_str(&reply->data, "basis", assignment.basis);
    (void)json_push_kv_str(&reply->data, "group", found ? row.group : "");
    (void)json_push_kv_str(&reply->data, "group_purpose", group_purpose);
    (void)json_push_kv_str(&reply->data, "module", module);
    (void)json_push_kv_str(&reply->data, "summary", summary);
}
