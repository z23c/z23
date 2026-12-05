/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Exact registry-policy gate for the local MCP adapter (see mcp_policy.h). */

#include "mcp_policy.h"

#include "command/native_command.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

static bool refuse(struct mcp_refusal *why, const char *code,
                   const char *message, const struct zcl_command_spec *spec)
{
    why->code = code;
    why->message = message;
    why->detail = spec ? spec->path : NULL;
    return false;
}

/* True when key appears as a whole item of the spec's comma-separated list. */
static bool keys_declare(const char *keys, const char *key)
{
    size_t n = strlen(key);
    for (const char *p = keys; p && *p;) {
        const char *end = strchr(p, ',');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        if (len == n && memcmp(p, key, n) == 0)
            return true;
        p = end ? end + 1 : p + len;
    }
    return false;
}

static bool input_truthy(const struct json_value *input, const char *key)
{
    const struct json_value *v = json_get(input, key);
    if (!v)
        return false;
    switch (v->type) {
    case JSON_BOOL:
        return json_get_bool(v);
    case JSON_STR:
        return json_get_str(v) && json_get_str(v)[0];
    case JSON_NULL:
        return false;
    default:
        return true;
    }
}

static bool input_is_true(const struct json_value *input, const char *key)
{
    const struct json_value *v = json_get(input, key);
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

static bool ends_with(const char *s, const char *suffix)
{
    size_t a = strlen(s), b = strlen(suffix);
    return a >= b && memcmp(s + a - b, suffix, b) == 0;
}

static bool commit_attempted(const struct zcl_command_spec *spec,
                             const struct json_value *input)
{
    const struct json_value *mode = json_get(input, "mode");
    return ends_with(spec->path, ".commit") || input_truthy(input, "confirm") ||
           input_truthy(input, "plan_id") ||
           input_truthy(input, "plan_token") ||
           (mode && mode->type == JSON_STR && json_get_str(mode) &&
            strcmp(json_get_str(mode), "commit") == 0);
}

static bool flow_declared(const char *keys)
{
    return keys_declare(keys, "plan_id") || keys_declare(keys, "plan_token") ||
           keys_declare(keys, "confirm") || keys_declare(keys, "mode");
}

/* The registry has no stage attribute, so the plan stage of a plan/commit
 * pair is recognised by its pairing: the path is "<stem>.plan" and the same
 * registry holds "<stem>.commit" as a mutation. No registry, or
 * no such partner, means no exemption. */
static bool is_plan_stage(const struct zcl_command_spec *spec,
                          const struct zcl_command_registry *registry)
{
    char partner[ZCL_COMMAND_MAX_PATH];
    const struct zcl_command_spec *other;
    size_t n = strlen(spec->path);
    bool alias = false;
    if (!registry || !ends_with(spec->path, ".plan") ||
        n - 5 + 7 >= sizeof(partner))
        return false;
    memcpy(partner, spec->path, n - 5);
    memcpy(partner + n - 5, ".commit", 8);
    other = zcl_command_registry_find(registry, partner, &alias);
    return other && !alias && other != spec &&
           other->effect != ZCL_COMMAND_EFFECT_READ;
}

/* Every check is derived from what the contract declares AND what the request
 * supplies; a key the contract does not declare never waives a check. */
static bool plan_commit_allows(const struct zcl_command_spec *spec,
                               const struct zcl_command_registry *registry,
                               const struct json_value *input,
                               struct mcp_refusal *why)
{
    const char *keys = spec->input_keys ? spec->input_keys : "";
    bool has_plan = keys_declare(keys, "plan_id");
    bool has_token = keys_declare(keys, "plan_token");
    if (!commit_attempted(spec, input)) {
        if (flow_declared(keys) || is_plan_stage(spec, registry))
            return true; /* plan half: the leaf returns its plan, no commit */
        return refuse(why, "MUTATION_NO_CONFIRMATION_FLOW",
                      "mutation declares no plan or confirm input and is not a plan leaf; "
                      "use z23_describe to find a plan-first leaf", spec);
    }
    if (!has_plan && !has_token)
        return refuse(why, "MUTATION_NO_CONFIRMATION_FLOW",
                      "commit leaf declares no plan_id or plan_token input; "
                      "run its plan leaf from the CLI instead", spec);
    if (has_plan && !input_truthy(input, "plan_id"))
        return refuse(why, "PLAN_ID_REQUIRED",
                      "commit needs the plan_id returned by the plan call", spec);
    if (has_token && !input_truthy(input, "plan_token"))
        return refuse(why, "PLAN_TOKEN_REQUIRED",
                      "commit needs the plan_token returned by the plan call",
                      spec);
    if (keys_declare(keys, "confirm") && !input_is_true(input, "confirm"))
        return refuse(why, "CONFIRM_REQUIRED",
                      "commit needs confirm set to true", spec);
    return true;
}

static bool confirmation_allows(const struct zcl_command_spec *spec,
                                const struct zcl_command_registry *registry,
                                const struct json_value *input,
                                struct mcp_refusal *why)
{
    switch (spec->confirmation) {
    case ZCL_COMMAND_CONFIRM_PLAN_COMMIT:
        return plan_commit_allows(spec, registry, input, why);
    case ZCL_COMMAND_CONFIRM_IDEMPOTENCY:
        if (!spec->input_keys || !keys_declare(spec->input_keys, "idempotency_key"))
            return refuse(why, "MUTATION_NO_CONFIRMATION_FLOW",
                          "this command changes data but does not accept an "
                          "idempotency_key to identify retries; run it from "
                          "the command line instead", spec);
        if (!input_truthy(input, "idempotency_key"))
            return refuse(why, "IDEMPOTENCY_KEY_REQUIRED",
                          "this command needs an idempotency_key to identify "
                          "retries; provide a unique key for this operation "
                          "and reuse it when retrying the same operation", spec);
        return true;
    default:
        return refuse(why, "MUTATION_NO_CONFIRMATION_FLOW",
                      "this command changes data but has no confirmation "
                      "steps available through MCP; use z23_describe to "
                      "check how to run it from the command line", spec);
    }
}

bool mcp_policy_fleet_write(const struct zcl_command_spec *spec)
{
    static const char *const leaves[] = {"fleet.board.post", "fleet.wiki.write",
                                         "fleet.bundle.offer",
                                         "fleet.bundle.fetch"};
    if (!spec || spec->mode == ZCL_COMMAND_MODE_BRANCH ||
        spec->effect != ZCL_COMMAND_EFFECT_MUTATE ||
        spec->risk != ZCL_COMMAND_RISK_APP_WRITE ||
        spec->authority == ZCL_COMMAND_AUTH_OWNER ||
        spec->layer == ZCL_COMMAND_LAYER_CORE)
        return false;
    for (size_t i = 0; i < sizeof(leaves) / sizeof(leaves[0]); i++)
        if (strcmp(spec->path, leaves[i]) == 0)
            return true;
    return false;
}

const char *mcp_policy_bundle_path_key(const struct zcl_command_spec *spec)
{
    if (!spec || !spec->path)
        return NULL;
    if (strcmp(spec->path, "fleet.bundle.offer") == 0)
        return "file";
    if (strcmp(spec->path, "fleet.bundle.fetch") == 0)
        return "out";
    return NULL;
}

/* A realpath root that bounds something: absolute and not "/". */
static bool root_usable(const char *root)
{
    return root && root[0] == '/' && root[1] != '\0' &&
           strnlen(root, PATH_MAX) < PATH_MAX;
}

/* True when the component after the slash at p is ".git" in any letter
 * case: a case-insensitive volume (Darwin's default) opens .GIT as .git. */
static bool git_component(const char *p)
{
    return p[1] == '.' && (p[2] | 0x20) == 'g' && (p[3] | 0x20) == 'i' &&
           (p[4] | 0x20) == 't' && (p[5] == '\0' || p[5] == '/');
}

/* True when path is root or below it on a component boundary (root /a/b
 * never admits /a/bc) and no component below root is ".git". */
static bool path_in_checkout(const char *path, const char *root)
{
    size_t n = strlen(root);
    const char *rest = path + n;
    if (strncmp(path, root, n) != 0 || (*rest != '\0' && *rest != '/'))
        return false;
    for (const char *p = strchr(rest, '/'); p; p = strchr(p + 1, '/'))
        if (git_component(p))
            return false;
    return true;
}

static bool path_refuse(struct mcp_refusal *why,
                        const struct zcl_command_spec *spec, const char *key,
                        const char *root, char *message, size_t cap)
{
    bool offer = strcmp(key, "file") == 0;
    const char *cli = offer ? "z23 fleet bundle offer" : "z23 fleet bundle fetch";
    int n = -1;
    if (message && cap && !root_usable(root))
        n = snprintf(message, cap,
                     "a checkout is required: this server was started without "
                     "--checkout, so --fleet-writes admits no %s path for %s; "
                     "restart it with --checkout=<git toplevel> or run `%s` "
                     "from the command line",
                     key, spec->path, cli);
    else if (message && cap)
        n = snprintf(message, cap,
                     "%s must be an absolute path that resolves inside the "
                     "allowed root %s (the served checkout), outside any .git "
                     "directory%s; run `%s` from the command line for any "
                     "other path",
                     key, root, offer ? "" : ", and must not exist yet", cli);
    const char *text = message;
    if (n < 0 || (size_t)n >= cap)
        text = "fleet bundle paths must resolve inside the served checkout, "
               "outside .git, and a checkout is required; use the command "
               "line for any other path";
    return refuse(why, "FLEET_WRITE_PATH_REFUSED", text, spec);
}

const char *mcp_policy_bundle_path(const struct zcl_command_spec *spec,
                                   const struct json_value *input)
{
    const char *key = mcp_policy_bundle_path_key(spec);
    const struct json_value *v = key && input ? json_get(input, key) : NULL;
    const char *path = v && v->type == JSON_STR ? json_get_str(v) : NULL;
    return path && path[0] == '/' && strnlen(path, PATH_MAX) < PATH_MAX ? path
                                                                         : NULL;
}

bool mcp_policy_fleet_write_path(const struct zcl_command_spec *spec,
                                 const char *path, const char *resolved,
                                 const char *root, char *message,
                                 size_t message_cap, struct mcp_refusal *why)
{
    const char *key = mcp_policy_bundle_path_key(spec);
    if (!key)
        return true;
    if (path && path[0] == '/' && resolved && resolved[0] == '/' &&
        root_usable(root) && path_in_checkout(resolved, root))
        return true;
    return path_refuse(why, spec, key, root, message, message_cap);
}

bool mcp_policy_app_open(const struct zcl_command_spec *spec)
{
    return spec && spec->mode != ZCL_COMMAND_MODE_BRANCH &&
           strcmp(spec->path, "app.open") == 0 &&
           spec->effect == ZCL_COMMAND_EFFECT_MUTATE &&
           spec->risk == ZCL_COMMAND_RISK_APP_WRITE &&
           spec->authority != ZCL_COMMAND_AUTH_OWNER &&
           spec->layer == ZCL_COMMAND_LAYER_APP;
}

bool mcp_policy_app_keep(const struct zcl_command_spec *spec)
{
    return spec && spec->mode != ZCL_COMMAND_MODE_BRANCH &&
           strcmp(spec->path, "app.keep") == 0 &&
           spec->effect == ZCL_COMMAND_EFFECT_MUTATE &&
           spec->risk == ZCL_COMMAND_RISK_APP_WRITE &&
           spec->authority != ZCL_COMMAND_AUTH_OWNER &&
           spec->layer == ZCL_COMMAND_LAYER_APP;
}

bool mcp_policy_app_adopt(const struct zcl_command_spec *spec)
{
    return spec && spec->path && strcmp(spec->path, "app.adopt") == 0 &&
           spec->availability == ZCL_COMMAND_READY && spec->mode == ZCL_COMMAND_MODE_SYNC &&
           spec->effect == ZCL_COMMAND_EFFECT_MUTATE && spec->risk == ZCL_COMMAND_RISK_APP_WRITE &&
           spec->authority == ZCL_COMMAND_AUTH_OWNER && spec->layer == ZCL_COMMAND_LAYER_APP &&
           spec->scope == ZCL_COMMAND_SCOPE_LOCAL && spec->confirmation == ZCL_COMMAND_CONFIRM_NONE;
}

bool mcp_policy_app_receive(const struct zcl_command_spec *spec)
{
    return spec && spec->path && strcmp(spec->path, "app.receive") == 0 &&
           spec->availability == ZCL_COMMAND_READY && spec->mode == ZCL_COMMAND_MODE_SYNC &&
           spec->effect == ZCL_COMMAND_EFFECT_MUTATE && spec->risk == ZCL_COMMAND_RISK_APP_WRITE &&
           spec->authority == ZCL_COMMAND_AUTH_OWNER && spec->layer == ZCL_COMMAND_LAYER_APP &&
           spec->scope == ZCL_COMMAND_SCOPE_LOCAL && spec->confirmation == ZCL_COMMAND_CONFIRM_NONE &&
           spec->transports == ZCL_COMMAND_TRANSPORT_NATIVE;
}

bool mcp_policy_app_share(const struct zcl_command_spec *spec)
{
    return spec && spec->path && strcmp(spec->path, "app.share") == 0 &&
           spec->availability == ZCL_COMMAND_READY && spec->mode == ZCL_COMMAND_MODE_SYNC &&
           spec->effect == ZCL_COMMAND_EFFECT_MUTATE && spec->risk == ZCL_COMMAND_RISK_APP_WRITE &&
           spec->authority == ZCL_COMMAND_AUTH_OWNER && spec->layer == ZCL_COMMAND_LAYER_APP &&
           spec->scope == ZCL_COMMAND_SCOPE_LOCAL && spec->confirmation == ZCL_COMMAND_CONFIRM_NONE &&
           spec->transports == ZCL_COMMAND_TRANSPORT_NATIVE;
}

bool mcp_policy_app_personalize(const struct zcl_command_spec *spec)
{
    return spec && spec->path && strcmp(spec->path, "app.personalize") == 0 &&
           spec->availability == ZCL_COMMAND_READY && spec->mode == ZCL_COMMAND_MODE_SYNC &&
           spec->effect == ZCL_COMMAND_EFFECT_MUTATE && spec->risk == ZCL_COMMAND_RISK_APP_WRITE &&
           spec->authority == ZCL_COMMAND_AUTH_OWNER && spec->layer == ZCL_COMMAND_LAYER_APP &&
           spec->scope == ZCL_COMMAND_SCOPE_LOCAL && spec->confirmation == ZCL_COMMAND_CONFIRM_PLAN_COMMIT &&
           spec->transports == ZCL_COMMAND_TRANSPORT_NATIVE;
}

bool mcp_policy_app_inspect(const struct zcl_command_spec *spec)
{
    return spec && spec->path &&
           strcmp(spec->path, "zcode.package.bundle.verify") == 0 &&
           spec->effect == ZCL_COMMAND_EFFECT_READ &&
           spec->layer == ZCL_COMMAND_LAYER_APP &&
           spec->scope == ZCL_COMMAND_SCOPE_LOCAL &&
           spec->transports == ZCL_COMMAND_TRANSPORT_NATIVE;
}

/* Selection keys that make app.get fetch, receive or trust. Absent means
 * the catalog list. NULL input has none of them. */
static bool app_catalog_selection_empty(const struct json_value *input)
{
    static const char *const keys[] = {
        "name", "root", "publisher", "offer_id", "token", "plan_id", "confirm"};
    if (input && input->type != JSON_OBJ)
        return false;
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
        if (input && json_get(input, keys[i]))
            return false;
    return true;
}

bool mcp_policy_app_catalog(const struct zcl_command_spec *spec,
                            const struct json_value *input)
{
    return spec && spec->path && strcmp(spec->path, "app.get") == 0 &&
           app_catalog_selection_empty(input);
}

/* Read leaves that return wallet amounts without declaring the wallet
 * request capability: the metaverse custody reports and the agent grant and
 * spend telemetry and the store purchase history. A leaf that reports no
 * wallet amount stays OFF this list and runs under the default `true` of
 * mcp_policy_allows: ops.telemetry.mcp.* reads only the local MCP server's
 * own request log (method, tool, latency, refusal code). */
bool mcp_policy_wallet_data(const struct zcl_command_spec *spec)
{
    static const char *const leaves[] = {
        "metaverse.agent.money", "metaverse.agent.liquidity",
        "ops.telemetry.agents.grants", "ops.telemetry.agents.activity",
        "app.store.purchases"};
    if (!spec)
        return false;
    if (spec->required_capabilities & ZCL_COMMAND_CAP_WALLET_REQUEST)
        return true;
    for (size_t i = 0; i < sizeof(leaves) / sizeof(leaves[0]); i++)
        if (spec->path && strcmp(spec->path, leaves[i]) == 0)
            return true;
    return false;
}

bool mcp_policy_wallet_read(const struct zcl_command_spec *spec)
{
    return mcp_policy_wallet_data(spec) && spec->mode != ZCL_COMMAND_MODE_BRANCH &&
           spec->effect == ZCL_COMMAND_EFFECT_READ &&
           spec->risk != ZCL_COMMAND_RISK_WALLET &&
           spec->risk != ZCL_COMMAND_RISK_CORE_RECOVERY &&
           spec->authority != ZCL_COMMAND_AUTH_OWNER;
}

bool mcp_policy_hotswap_probe(const struct zcl_command_spec *spec)
{
    /* Every field the dev.def row declares today, so a reclassified leaf
     * (a mutation, a wallet or core-recovery risk, another authority or
     * layer) is no longer this exception and falls back to the plain
     * policy. Why probe and nothing else: it is the one owner leaf that is
     * verify-only. Its so_path form seals the module into a memfd and
     * hotswap_module_publish returns before the registry commit; its
     * source forms build under build/ and the shared dev artifact cache,
     * then take that same path. dev.hotswap.apply forwards to the resident
     * node and is never admitted here. */
    return spec && spec->path && strcmp(spec->path, "dev.hotswap.probe") == 0 &&
           spec->mode == ZCL_COMMAND_MODE_SYNC &&
           spec->effect == ZCL_COMMAND_EFFECT_READ &&
           spec->risk == ZCL_COMMAND_RISK_READ &&
           spec->layer == ZCL_COMMAND_LAYER_DEV &&
           spec->authority == ZCL_COMMAND_AUTH_OWNER;
}

bool mcp_policy_allows(const struct zcl_command_spec *spec,
                       const struct zcl_command_registry *registry,
                       const struct json_value *input,
                       struct mcp_refusal *why)
{
    if (!spec || spec->mode == ZCL_COMMAND_MODE_BRANCH)
        return refuse(why, "NOT_A_LEAF",
                      "path is not a runnable command; use z23_describe", spec);
    /* Keep is a native owner decision even if its catalog later gains a
     * generic confirmation flow. Only apps_keep may request that window. */
    if (spec->path && strcmp(spec->path, "app.keep") == 0)
        return refuse(why, "KEEP_NATIVE_CONFIRMATION_REQUIRED",
                      "use apps_keep to request the native owner confirmation window", spec);
    /* Read-effect leaves are refused on the same wallet, core-recovery and
     * owner axes as mutations, so a misclassified leaf still cannot run. */
    if (spec->effect == ZCL_COMMAND_EFFECT_READ) {
        if (spec->risk == ZCL_COMMAND_RISK_WALLET)
            return refuse(why, "READ_REFUSED_WALLET_RISK",
                          "wallet-risk commands are not available here", spec);
        if (spec->risk == ZCL_COMMAND_RISK_CORE_RECOVERY)
            return refuse(why, "READ_REFUSED_CORE_RECOVERY",
                          "core-recovery commands are not available here", spec);
        /* The named exception, before the owner-authority refusal: probe is
         * the one owner leaf an opt-in admits, and only on a server started
         * with --hotswap-probe (mcp_policy_hotswap_probe says why it is the
         * only one). Here the switch is off, so the code stays the plain
         * owner-authority refusal; the body names the switch and states the
         * write set exactly, because for an operator this text is the
         * confinement promise behind the opt-in. */
        if (mcp_policy_hotswap_probe(spec))
            return refuse(why, "READ_REFUSED_OWNER_AUTHORITY",
                          "dev.hotswap.probe is verify-only: so_path writes "
                          "nothing to disk; a source form builds under "
                          "build/ and the dev artifact cache "
                          "(${ZCL_DEV_ARTIFACT_CACHE:-~/.cache/zclassic23/"
                          "dev-artifacts}/hotswap-v1/); either way it "
                          "dlopens the module, runs its self-test and "
                          "commits nothing to the resident node; the owner "
                          "can start the server with --hotswap-probe to "
                          "allow it", spec);
        if (spec->authority == ZCL_COMMAND_AUTH_OWNER)
            return refuse(why, "READ_REFUSED_OWNER_AUTHORITY",
                          "owner-authority commands are not available here", spec);
        if (mcp_policy_wallet_data(spec))
            return refuse(why, "READ_REFUSED_WALLET_DATA",
                          "wallet data is withheld from MCP clients by default; "
                          "the owner can start the server with --wallet-reads "
                          "to allow it", spec);
        return true;
    }
    if (spec->risk == ZCL_COMMAND_RISK_WALLET)
        return refuse(why, "MUTATION_REFUSED_WALLET_RISK",
                      "mutating wallet-risk commands are not available here",
                      spec);
    if (spec->risk == ZCL_COMMAND_RISK_CORE_RECOVERY)
        return refuse(why, "MUTATION_REFUSED_CORE_RECOVERY",
                      "mutating core-recovery commands are not available here",
                      spec);
    if (spec->authority == ZCL_COMMAND_AUTH_OWNER)
        return refuse(why, "MUTATION_REFUSED_OWNER_AUTHORITY",
                      "mutating owner-authority commands are not available here",
                      spec);
    if (spec->layer == ZCL_COMMAND_LAYER_CORE)
        return refuse(why, "MUTATION_REFUSED_CORE_LAYER",
                      "mutating core-layer commands are not available here",
                      spec);
    return confirmation_allows(spec, registry, input, why);
}

bool mcp_policy_fleet_vitals(const struct zcl_command_spec *spec)
{
    return spec && spec->path && strcmp(spec->path, "fleet.vitals.table") == 0 &&
           spec->handler == zcl_native_handle_fleet_vitals_table &&
           spec->effect == ZCL_COMMAND_EFFECT_READ &&
           spec->layer == ZCL_COMMAND_LAYER_OPS &&
           spec->scope == ZCL_COMMAND_SCOPE_LOCAL &&
           spec->transports == ZCL_COMMAND_TRANSPORT_NATIVE;
}

bool mcp_policy_fleet_place(const struct zcl_command_spec *spec)
{
#ifdef ZCL_DEV_BUILD
    return spec && spec->path && strcmp(spec->path, "dev.fleet.job") == 0 &&
           spec->handler == zcl_native_handle_dev_fleet_job &&
           spec->effect == ZCL_COMMAND_EFFECT_MUTATE &&
           spec->layer == ZCL_COMMAND_LAYER_DEV &&
           spec->scope == ZCL_COMMAND_SCOPE_LOCAL &&
           spec->transports == ZCL_COMMAND_TRANSPORT_NATIVE;
#else
    (void)spec;
    return false;
#endif
}

bool mcp_policy_fleet_link(const struct zcl_command_spec *spec)
{
    if (!spec || !spec->path || strcmp(spec->path, "fleet.link.probe"))
        return false;
    return spec->handler == zcl_native_handle_fleet_link_probe &&
           spec->effect == ZCL_COMMAND_EFFECT_MUTATE &&
           spec->risk == ZCL_COMMAND_RISK_DEV_MUTATION &&
           spec->layer == ZCL_COMMAND_LAYER_OPS &&
           spec->scope == ZCL_COMMAND_SCOPE_LOCAL &&
           spec->transports == ZCL_COMMAND_TRANSPORT_NATIVE;
}

bool mcp_policy_fleet_link_route(const struct zcl_command_spec *spec)
{
    if (!spec || !spec->path)
        return false;
    if (strcmp(spec->path, "fleet.link.route") != 0)
        return false;
    if (spec->handler != zcl_native_handle_fleet_link_route)
        return false;
    if (spec->effect != ZCL_COMMAND_EFFECT_READ ||
        spec->risk != ZCL_COMMAND_RISK_READ)
        return false;
    if (spec->scope != ZCL_COMMAND_SCOPE_LOCAL)
        return false;
    return spec->layer == ZCL_COMMAND_LAYER_OPS &&
           spec->transports == ZCL_COMMAND_TRANSPORT_NATIVE;
}
