/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: fleet.vitals.table - one table of every named machine's load,
 *          memory and disk, measured now.
 *
 * Read-only. A local row calls the shared measurement directly
 * (zcl_fleet_vitals_measure). A remote row spawns ONE fixed ssh argv whose
 * ProxyCommand is this binary's raw HOST client and whose remote command is
 * the fixed read leaf `<slot> fleet vitals read --json`; stdout is captured
 * (64 KiB) under the per-machine deadline and its zcl.result.v1 `data` is
 * taken. Remote rows run on their own threads, so the wall time is about the
 * slowest machine, not the sum. Nothing is written locally or remotely.
 *
 * INPUT  machines[1..16] {label [a-z0-9-]{1,16}, and either local:true or
 *        route_file (absolute path of a client.json), slot (absolute path of
 *        the REMOTE z23) and host_alias [A-Za-z0-9._-]{1,64}};
 *        or the exact string "roster";
 *        deadline_ms 1000..20000 (default 8000).
 * NO INPUT (no machines key): this box alone, measured now, with a note on
 *        what a remote row needs. Never a refusal. With fewer than two measured
 *        machines nothing is compared, so best is null and no machine is recommended.
 *        This command probes live and never reads ledger rows. A remote reporting
 *        positive age_s is shown as stale and excluded from the comparison.
 * ROSTER machines:"roster" reads the verified enrolment roster already on
 *        disk (fleet_roster_each_existing). Row 0 is always this box. Up to
 *        15 further enrolled machines follow, newest enrolment per box pubkey.
 *        A name that is not a 1..16 label is skipped. Active paired routes
 *        are probed using the peer name as the SSH alias and z23 on its PATH.
 *        An enrolled machine without a route is shown as no_route.
 *        A missing roster returns this box alone with roster_available false
 *        and never fails the call. The read uses only existing-state entry
 *        points and creates no key and no directory.
 * OUTPUT zcl.fleet_vitals_table.v1: rows[] (input order; reachable rows carry
 *        age_s, spare_cores_centi, load1_per_core_centi, jobs_running, jobs_queued
 *        and spare_rank), best, advice, age_note and screen (rank order), and
 *        the cluster GPU summary gpu_machines_available, gpu_total_count and
 *        gpu_max_vram_mb: over reachable machines with gpu_available and a
 *        positive gpu_count only, so an unreachable machine never contributes;
 *        gpu_max_vram_mb is the largest known positive gpu_vram_mb, 0 when no
 *        reachable GPU machine reports one.
 *        Every row carries arch: the peer's canonical architecture string
 *        from its fleet.vitals.read (the uname(2) spelling amd64 folds to
 *        x86_64) — what dev.fleet.job's required_arch compares. JSON null
 *        when no remote reading arrived (unreachable, no_route) or an older
 *        slot omitted the field; never fabricated.
 *        Every row carries gpu_count, gpu_available, gpu_vendor and
 *        gpu_vram_mb (null when unknown). A remote zcl.fleet_vitals_read.v1
 *        that omits those fields stays reachable and uses 0, false, "none"
 *        and null. A present field that contradicts the others (a zero count
 *        with availability, a vendor other than none, or a VRAM total; a
 *        positive count with availability false or vendor none) is BAD_REPLY.
 *        Every row also carries transport, link_health and slow_reason.
 *        A machine that fails is {label, reachable:false, error}; it never
 *        fails the call. Error codes: DEADLINE, SPAWN_FAILED, REMOTE_EXIT,
 *        BAD_REPLY, SSH_UNRESOLVED, SELF_UNRESOLVED, NO_ROUTE,
 *        REMOTE_LEAF_MISSING.
 * REFUSALS (before any spawn) TABLE_INPUT_REFUSED, TABLE_TOO_MANY_MACHINES,
 *        TABLE_LABEL_REFUSED, TABLE_ALIAS_REFUSED, TABLE_ROUTE_REFUSED,
 *        TABLE_SLOT_REFUSED, TABLE_DEADLINE_REFUSED. */

/* Z23_TOOL_V1
{
  "profile": "readonly-local-v1",
  "path": "fleet.vitals.table",
  "parent": "fleet.vitals",
  "handler": "zcl_native_handle_fleet_vitals_table",
  "summary": "Which machine has spare CPU: load, queue, memory and disk per machine",
  "semantics": [
    "Measures this box and, for each named remote machine, runs the fixed ",
    "read leaf fleet vitals read over the host tunnel with one pinned ssh ",
    "argv, concurrently, each under its own deadline. At most 16 machines. ",
    "A machine that cannot be reached shows as unreachable with an error ",
    "code and never fails the call. With no input it shows this box alone. ",
    "Passing machines as the string roster reads the verified enrolment ",
    "roster already on disk: this box plus up to 15 enrolled machines. It ",
    "creates no key and writes nothing. An enrolled machine with no tunnel ",
    "route is shown and not probed. Every row reports transport, link ",
    "health and a slow-path reason. ",
    "Each row carries spare cores, build queue depth and age, and the screen ",
    "ranks machines by spare cores; every number is measured during the ",
    "call. It writes nothing."
  ],
  "input_schema": "zcl.fleet_vitals_table_input.v1",
  "output_schema": "zcl.fleet_vitals_table.v1",
  "input_keys": ["machines", "deadline_ms"],
  "example": "z23 fleet vitals table",
  "tags": ["fleet", "vitals", "table", "load", "memory", "disk", "machines"],
  "authority": "operator",
  "budget_bytes": 32768,
  "latency": "foreground",
  "cost": "low",
  "test_group": "fleet_vitals_table"
}
*/

#include "command/native_command.h"
#include "command/native_fleet.h"
#include "command/native_pair_common.h"

#include "base/cleanse.h"
#include "fleet_enrol.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/os_proc.h"
#include "platform/private_file.h"
#include "platform/time_compat.h"
#include "util/spawn.h"
#include "util/workpool.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

/* The canonical host architecture both vitals leaves share, implemented in
 * tools/command/native_fleet_vitals_read.c (declared here so this slice's
 * file set stays disjoint; the same extern seam
 * tools/command/native_fleet_steer_carriage.c already uses). */
extern void zcl_fleet_vitals_arch(char *out, size_t cap);
extern bool zcl_fleet_vitals_arch_clean(const char *text);

#define VT_MACHINES_MAX 16u
#define VT_ROSTER_EXTRA (VT_MACHINES_MAX - 1u)
#define VT_CAPTURE_MAX (64u * 1024u)
#define VT_DEADLINE_MIN 1000
#define VT_DEADLINE_MAX 20000
#define VT_DEADLINE_DEFAULT 8000
#define VT_BAR_CELLS 20

struct vt_machine {
    char label[17];
    bool local;
    bool no_route; /* valid input with no tunnel route: shown, never probed */
    enum pair_route_status pairing;
    char route[PAIR_PATH_MAX];
    char slot[1024];
    char alias[65];
    /* outcome */
    bool reachable;
    char error[24];
    int64_t rtt_ms;
    struct zcl_fleet_vitals_now now;
    int64_t age_s;
    int64_t cpu_busy_pct; /* -1 when unreported or invalid */
    char arch[64];        /* canonical arch; empty when unreported */
    bool implicit;      /* the no-input default row */
    int64_t spare_centi; /* estimated idle centi-cores; INT64_MIN when unknown */
    int rank;           /* 1 = most spare capacity; 0 = not ranked */
    /* remote plumbing */
    const char *ssh;
    const char *self;
    int deadline_ms;
    char *capture;
};

/* ---- charset (the host shell's: nothing a shell or ssh would reread) --- */

static bool vt_alnum(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static bool vt_token_byte(unsigned char c)
{
    return vt_alnum(c) || c == '.' || c == '_' || c == '-';
}

static bool vt_token_valid(const char *text, size_t maximum)
{
    if (!text || !vt_alnum((unsigned char)text[0]))
        return false;
    size_t length = strnlen(text, maximum + 1);
    if (length > maximum)
        return false;
    for (size_t i = 0; i < length; ++i)
        if (!vt_token_byte((unsigned char)text[i]))
            return false;
    return true;
}

static bool vt_component_valid(const char *c, size_t size)
{
    if (!size || (size == 1 && c[0] == '.') || (size == 2 && !memcmp(c, "..", 2)))
        return false;
    for (size_t i = 0; i < size; ++i)
        if (!vt_token_byte((unsigned char)c[i]))
            return false;
    return true;
}

static bool vt_path_valid(const char *path)
{
    if (!path || path[0] != '/')
        return false;
    size_t length = strnlen(path, 1024);
    if (length >= 1024 || length < 2)
        return false;
    for (const char *c = path + 1; c <= path + length;) {
        const char *end = strchr(c, '/');
        size_t size = end ? (size_t)(end - c) : strlen(c);
        if (!vt_component_valid(c, size))
            return false;
        c += size + 1;
    }
    return true;
}

static bool vt_regular_file(const char *path)
{
#if !defined(_WIN32)
    struct stat st;
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode);
#else
    (void)path;
    return false;
#endif
}

static bool vt_label_valid(const char *s)
{
    size_t n = s ? strnlen(s, 17) : 0;
    if (n < 1 || n > 16)
        return false;
    for (size_t i = 0; i < n; ++i)
        if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '-'))
            return false;
    return true;
}

/* ---- input ------------------------------------------------------------- */

static void vt_refuse(struct zcl_command_reply *reply, const char *code,
                      const char *message, const char *evidence)
{
    json_free(&reply->data);
    json_init(&reply->data);
    json_set_object(&reply->data);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, "read", false,
                           false, message, evidence);
}

static const char *vt_str(const struct json_value *o, const char *key)
{
    const struct json_value *v = json_get(o, key);
    return v && v->type == JSON_STR ? json_get_str(v) : NULL;
}

static bool vt_keys_known(const struct json_value *o, const char *const *keys, size_t n)
{
    for (size_t i = 0; i < o->num_children; ++i) {
        bool known = false;
        for (size_t k = 0; k < n; ++k)
            known = known || (o->keys[i] && !strcmp(o->keys[i], keys[k]));
        if (!known)
            return false;
    }
    return true;
}

/* The three remote fields, or the refusal code. */
static const char *vt_remote_refusal(const char *route, const char *slot, const char *alias)
{
    if (!route || !slot || !alias)
        return "TABLE_INPUT_REFUSED";
    if (!vt_token_valid(alias, 64))
        return "TABLE_ALIAS_REFUSED";
    if (!vt_path_valid(route) || !vt_regular_file(route))
        return "TABLE_ROUTE_REFUSED";
    if (!vt_path_valid(slot))
        return "TABLE_SLOT_REFUSED";
    return NULL;
}

/* A machine with no route is valid input (shown as no_route, never probed);
 * one with a route needs a valid slot and alias too. */
static const char *vt_route_fields(struct vt_machine *m, const char *route,
                                   const char *slot, const char *alias)
{
    if (!route) {
        if (slot && !vt_path_valid(slot))
            return "TABLE_SLOT_REFUSED";
        if (alias && !vt_token_valid(alias, 64))
            return "TABLE_ALIAS_REFUSED";
        m->no_route = true;
        return NULL;
    }
    const char *why = vt_remote_refusal(route, slot, alias);
    if (why)
        return why;
    snprintf(m->route, sizeof m->route, "%s", route);
    snprintf(m->slot, sizeof m->slot, "%s", slot);
    snprintf(m->alias, sizeof m->alias, "%s", alias);
    return NULL;
}

/* One machine object; returns the refusal code or NULL. */
static const char *vt_machine_parse(const struct json_value *o, struct vt_machine *m)
{
    static const char *const keys[] = {"label", "local", "route_file", "slot", "host_alias"};
    if (!o || o->type != JSON_OBJ || !vt_keys_known(o, keys, 5))
        return "TABLE_INPUT_REFUSED";
    const char *label = vt_str(o, "label");
    if (!vt_label_valid(label))
        return "TABLE_LABEL_REFUSED";
    snprintf(m->label, sizeof m->label, "%s", label);
    const struct json_value *local = json_get(o, "local");
    const char *route = vt_str(o, "route_file"), *slot = vt_str(o, "slot"),
               *alias = vt_str(o, "host_alias");
    if (local) {
        if (local->type != JSON_BOOL || !json_get_bool(local) || route || slot || alias)
            return "TABLE_INPUT_REFUSED";
        m->local = true;
        return NULL;
    }
    return vt_route_fields(m, route, slot, alias);
    return NULL;
}

static bool vt_deadline(const struct json_value *input, int *out)
{
    const struct json_value *d = input ? json_get(input, "deadline_ms") : NULL;
    *out = VT_DEADLINE_DEFAULT;
    if (!d)
        return true;
    if (d->type != JSON_INT)
        return false;
    int64_t v = json_get_int(d);
    if (v < VT_DEADLINE_MIN || v > VT_DEADLINE_MAX)
        return false;
    *out = (int)v;
    return true;
}

/* Parse every entry; the refusal code of the first bad one, or NULL. */
static const char *vt_parse_list(const struct json_value *list, struct vt_machine *m)
{
    for (size_t i = 0; i < json_size(list); ++i) {
        memset(&m[i], 0, sizeof m[i]);
        const char *why = vt_machine_parse(json_at(list, i), &m[i]);
        if (why)
            return why;
        for (size_t j = 0; j < i; ++j)
            if (!strcmp(m[i].label, m[j].label))
                return "TABLE_LABEL_REFUSED";
    }
    return NULL;
}

/* The list shape, count and deadline; the refusal code or NULL. */
static const char *vt_shape_refusal(const struct json_value *list, const struct json_value *input,
                                    int *deadline)
{
    if (!list || list->type != JSON_ARR || json_size(list) == 0)
        return "TABLE_INPUT_REFUSED";
    if (json_size(list) > VT_MACHINES_MAX)
        return "TABLE_TOO_MANY_MACHINES";
    if (!vt_deadline(input, deadline))
        return "TABLE_DEADLINE_REFUSED";
    return NULL;
}

/* Lowercase letters and digits pass, a dot or hyphen after the first byte
 * becomes a hyphen, anything else is dropped; at most 16 bytes. */
static size_t vt_label_from_host(const char *host, char label[17])
{
    size_t n = 0;
    for (const char *c = host; *c && n < 16; ++c) {
        char ch = (*c >= 'A' && *c <= 'Z') ? (char)(*c - 'A' + 'a') : *c;
        bool alnum = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9');
        if (alnum)
            label[n++] = ch;
        else if (n > 0 && (ch == '-' || ch == '.'))
            label[n++] = '-';
    }
    label[n] = 0;
    return n;
}

/* The no-input row: this box, labelled from its host name, measured now. */
static void vt_default_machine(struct vt_machine *m)
{
    char host[65] = "";
    memset(m, 0, sizeof *m);
#if !defined(_WIN32)
    if (gethostname(host, sizeof host - 1) != 0)
        host[0] = 0;
#endif
    if (vt_label_from_host(host, m->label) == 0)
        snprintf(m->label, sizeof m->label, "this-box");
    m->local = true;
    m->implicit = true;
}

/* ---- roster (existing state only; never creates a key or a directory) - */

#define VT_ROSTER_SCAN_MAX 64

struct vt_roster_pick {
    uint8_t box[FLEET_ENROL_PUBKEY_BYTES];
    int64_t enrolled_at;
    char label[17];
};

struct vt_roster_acc {
    struct vt_roster_pick picks[VT_ROSTER_SCAN_MAX];
    size_t count;
    uint8_t self[FLEET_ENROL_PUBKEY_BYTES];
    bool have_self;
    char local[17];
};

static bool vt_text_is_roster(const char *text)
{
    return text && strcmp(text, "roster") == 0;
}

static bool vt_roster_name_ok(const char *name)
{
    return vt_label_valid(name) && vt_token_valid(name, 16);
}

static bool vt_roster_on_disk(void)
{
    char path[FLEET_ENROL_PATH_MAX];
    if (!fleet_enrol_state_path_existing("machines.roster", path, sizeof path))
        return false;
    return !platform_private_path_absent(path);
}

static bool vt_roster_self_key(uint8_t out[FLEET_ENROL_PUBKEY_BYTES])
{
    const char *why = NULL;
    bool present = false;
    uint8_t seed[FLEET_ENROL_SEED_BYTES] = {0};
    bool ok = fleet_enrol_key_read_existing(seed, out, &present, &why) && present;
    memory_cleanse(seed, sizeof seed);
    return ok;
}

/* The operator key the roster was sealed under, or this box's own key when
 * this box is the manager and has never joined another operator. */
static bool vt_roster_operator(uint8_t out[FLEET_ENROL_PUBKEY_BYTES])
{
    const char *why = NULL;
    bool joined = false;
    if (!fleet_enrol_operator_read_existing(out, &joined, &why))
        return false;
    if (joined)
        return true;
    return vt_roster_self_key(out);
}

static bool vt_roster_index(const struct vt_roster_acc *acc, const uint8_t *box, size_t *at)
{
    for (size_t i = 0; i < acc->count; ++i) {
        if (!memcmp(acc->picks[i].box, box, FLEET_ENROL_PUBKEY_BYTES)) {
            *at = i;
            return true;
        }
    }
    return false;
}

static bool vt_roster_emitted_label(const struct vt_machine *m, size_t count,
                                    const char *local, const char *name)
{
    if (!name || !name[0] || (local[0] && !strcmp(name, local)))
        return true;
    for (size_t i = 1; i < count; ++i)
        if (!strcmp(m[i].label, name))
            return true;
    return false;
}

static void vt_roster_store(struct vt_roster_acc *acc, size_t at,
                            const struct fleet_machine *machine)
{
    const char *name = machine->receipt.invite.name;
    if (machine->enrolled_at < acc->picks[at].enrolled_at)
        return;
    acc->picks[at].enrolled_at = machine->enrolled_at;
    if (vt_roster_name_ok(name))
        snprintf(acc->picks[at].label, sizeof acc->picks[at].label, "%s", name);
    else
        acc->picks[at].label[0] = '\0';
}

static void vt_roster_add(struct vt_roster_acc *acc, const struct fleet_machine *machine)
{
    if (acc->count >= VT_ROSTER_SCAN_MAX)
        return;
    size_t at = acc->count++;
    memcpy(acc->picks[at].box, machine->receipt.box_pubkey, FLEET_ENROL_PUBKEY_BYTES);
    acc->picks[at].enrolled_at = INT64_MIN;
    acc->picks[at].label[0] = '\0';
    vt_roster_store(acc, at, machine);
}

static void vt_roster_visit(const struct fleet_machine *machine, void *user)
{
    struct vt_roster_acc *acc = user;
    size_t at = 0;
    if (acc->have_self &&
        !memcmp(machine->receipt.box_pubkey, acc->self, FLEET_ENROL_PUBKEY_BYTES))
        return;
    if (vt_roster_index(acc, machine->receipt.box_pubkey, &at))
        vt_roster_store(acc, at, machine);
    else
        vt_roster_add(acc, machine);
}

/* Check labels after newest-per-box selection so a superseded enrolment
 * cannot supply the name used to look up the paired route. */
static void vt_roster_fill(struct vt_machine *m, size_t *count,
                           const struct vt_roster_acc *acc)
{
#if !defined(_WIN32)
    char pair_dir[PAIR_PATH_MAX];
    bool have_pair_dir = pair_default_state_dir(pair_dir);
    uint64_t now = pair_now();
#endif
    *count = 1;
    for (size_t i = 0; i < acc->count && *count < VT_MACHINES_MAX; ++i) {
        if (vt_roster_emitted_label(m, *count, acc->local, acc->picks[i].label))
            continue;
        struct vt_machine *row = &m[*count];
        memset(row, 0, sizeof *row);
        snprintf(row->label, sizeof row->label, "%s", acc->picks[i].label);
        row->no_route = true;
#if !defined(_WIN32)
        struct pair_active_route active;
        if (have_pair_dir)
            row->pairing = pair_route_lookup(pair_dir, row->label, now, &active);
        if (row->pairing == PAIR_ROUTE_READY) {
            snprintf(row->route, sizeof row->route, "%s", active.route_file);
            snprintf(row->slot, sizeof row->slot, "z23");
            snprintf(row->alias, sizeof row->alias, "%s", row->label);
            row->no_route = false;
        }
#endif
        *count += 1;
    }
}

static bool vt_input_roster(const struct json_value *input, struct vt_machine *m,
                            size_t *count, int *deadline, bool *roster_mode,
                            bool *roster_available, struct zcl_command_reply *reply)
{
    uint8_t op[FLEET_ENROL_PUBKEY_BYTES];
    struct vt_roster_acc acc;
    struct fleet_roster_scan scan;
    const char *why = NULL;
    *roster_mode = true;
    *roster_available = false;
    if (!vt_deadline(input, deadline)) {
        vt_refuse(reply, "TABLE_DEADLINE_REFUSED",
                  "deadline_ms is 1000 to 20000; refused before any spawn", "deadline_ms");
        return false;
    }
    vt_default_machine(&m[0]);
    m[0].implicit = false;
    *count = 1;
    if (!vt_roster_on_disk() || !vt_roster_operator(op))
        return true;
    memset(&acc, 0, sizeof acc);
    acc.have_self = vt_roster_self_key(acc.self);
    snprintf(acc.local, sizeof acc.local, "%s", m[0].label);
    if (!fleet_roster_each_existing(op, vt_roster_visit, &acc, &scan, &why))
        return true;
    *roster_available = true;
    vt_roster_fill(m, count, &acc);
    return true;
}

/* Fills `m`/`count` or the refusal; nothing is spawned here. */
static bool vt_input(const struct zcl_command_request *request,
                     struct vt_machine m[VT_MACHINES_MAX], size_t *count,
                     int *deadline, bool *roster_mode, bool *roster_available,
                     struct zcl_command_reply *reply)
{
    const struct json_value *input = request ? request->input : NULL;
    const struct json_value *list = input ? json_get(input, "machines") : NULL;
    struct json_value parsed = {0};
    const char *why = NULL;
    *roster_mode = false;
    *roster_available = false;
    if (!list) { /* no machines key at all: this box alone, never a refusal */
        if (!vt_deadline(input, deadline)) {
            vt_refuse(reply, "TABLE_DEADLINE_REFUSED",
                      "deadline_ms is 1000 to 20000; refused before any spawn", "deadline_ms");
            return false;
        }
        vt_default_machine(&m[0]);
        *count = 1;
        return true;
    }
    if (list->type == JSON_STR && vt_text_is_roster(json_get_str(list)))
        return vt_input_roster(input, m, count, deadline, roster_mode, roster_available, reply);
    if (list->type == JSON_STR) { /* the CLI may carry the array as JSON text */
        const char *text = json_get_str(list);
        if (!text || !json_read(&parsed, text, strlen(text)))
            why = "TABLE_INPUT_REFUSED";
        else
            list = &parsed;
    }
    if (!why)
        why = vt_shape_refusal(list, input, deadline);
    if (!why)
        why = vt_parse_list(list, m);
    *count = why ? 0 : json_size(list);
    if (why)
        vt_refuse(reply, why, "machines is 1 to 16 valid machine objects; refused before any spawn",
                  "machines");
    json_free(&parsed);
    return why == NULL;
}

/* ---- measurement ------------------------------------------------------- */

static int64_t vt_field(const struct json_value *data, const char *key)
{
    const struct json_value *v = json_get(data, key);
    if (!v || v->type == JSON_NULL)
        return -1;
    if (v->type != JSON_INT)
        return -2;
    int64_t n = json_get_int(v);
    return n >= 0 && n < INT64_C(1000000000000000) ? n : -2;
}

static void vt_read_utilization(struct vt_machine *m, const struct json_value *data)
{
    int64_t age = vt_field(data, "age_s");
    m->age_s = age > 0 ? age : 0;
    const struct json_value *v = json_get(data, "cpu_busy_pct");
    if (!v || (v->type != JSON_INT && v->type != JSON_REAL))
        return;
    double busy = json_get_real(v);
    if (isfinite(busy) && busy >= 0.0)
        m->cpu_busy_pct = busy > 100.0 ? 100 : (int64_t)busy;
}

static bool vt_gpu_token(const char *text)
{
    static const char *const names[] = {
        "nvidia", "amd", "intel", "apple", "other", "none", "mixed", NULL,
    };
    size_t i = 0;
    if (!text)
        return false;
    while (names[i] && strcmp(text, names[i]) != 0)
        ++i;
    return names[i] != NULL;
}

/* Absent or null is the older-peer default. A present value of the wrong
 * type or outside the token set refuses the row as a bad reply. */
static bool vt_gpu_key_set(const struct json_value *v)
{
    return v && v->type != JSON_NULL;
}

/* Zero devices are unavailable, vendor "none", VRAM unknown. A positive
 * count is available and names a vendor other than "none". Unknown VRAM
 * stays legal on a positive count. */
static bool vt_gpu_fields_agree(const struct zcl_fleet_vitals_now *now)
{
    if (now->gpu_count == 0)
        return !now->gpu_available && strcmp(now->gpu_vendor, "none") == 0 &&
               now->gpu_vram_mb < 0;
    return now->gpu_available && strcmp(now->gpu_vendor, "none") != 0;
}

static bool vt_gpu_count(const struct json_value *v, int *count)
{
    int64_t n;
    if (!v || v->type == JSON_NULL)
        return true;
    if (v->type != JSON_INT)
        return false;
    n = json_get_int(v);
    if (n < 0 || n > 256)
        return false;
    *count = (int)n;
    return true;
}

static bool vt_gpu_flag(const struct json_value *v, bool *out)
{
    if (!v || v->type == JSON_NULL) {
        *out = false;
        return true;
    }
    if (v->type != JSON_BOOL)
        return false;
    *out = json_get_bool(v);
    return true;
}

static bool vt_gpu_vendor_field(const struct json_value *v, char *out, size_t cap)
{
    const char *text;
    if (!v || v->type == JSON_NULL) {
        snprintf(out, cap, "none");
        return true;
    }
    if (v->type != JSON_STR)
        return false;
    text = json_get_str(v);
    if (!vt_gpu_token(text))
        return false;
    snprintf(out, cap, "%s", text);
    return true;
}

static bool vt_gpu_vram(const struct json_value *v, int64_t *out)
{
    int64_t n;
    if (!v || v->type == JSON_NULL) {
        *out = -1;
        return true;
    }
    if (v->type != JSON_INT)
        return false;
    n = json_get_int(v);
    if (n < 0)
        return false;
    *out = n;
    return true;
}

static bool vt_read_gpu(struct zcl_fleet_vitals_now *now, const struct json_value *data)
{
    const struct json_value *count = json_get(data, "gpu_count");
    const struct json_value *available = json_get(data, "gpu_available");
    const struct json_value *vendor = json_get(data, "gpu_vendor");
    const struct json_value *vram = json_get(data, "gpu_vram_mb");
    bool any = vt_gpu_key_set(count) || vt_gpu_key_set(available) ||
               vt_gpu_key_set(vendor) || vt_gpu_key_set(vram);
    now->gpu_count = 0;
    now->gpu_available = false;
    snprintf(now->gpu_vendor, sizeof now->gpu_vendor, "none");
    now->gpu_vram_mb = -1;
    if (!vt_gpu_count(count, &now->gpu_count) ||
        !vt_gpu_flag(available, &now->gpu_available) ||
        !vt_gpu_vendor_field(vendor, now->gpu_vendor, sizeof now->gpu_vendor) ||
        !vt_gpu_vram(vram, &now->gpu_vram_mb))
        return false;
    /* An older slot omits every GPU key. Anything it does send must agree. */
    if (!any)
        return true;
    return vt_gpu_fields_agree(now);
}

/* The remote arch: absent or null is an older peer and stays empty; a
 * present value must pass the strict token gate fleet.vitals enforces
 * (at most 63 bytes, no leading hyphen, token charset) — a subset
 * compatible with dev.fleet.job's fj_place_arch, which takes any
 * non-empty JSON string of at most 63 bytes verbatim and never refuses
 * a space or non-token byte of its own. A wrong type, dirty charset or
 * over-length string would make every placement fact on the row
 * suspect, so the row is a bad reply rather than a silently wrong
 * placement fact. */
static bool vt_read_arch(struct vt_machine *m, const struct json_value *data)
{
    const struct json_value *v = json_get(data, "arch");
    const char *text;
    m->arch[0] = '\0';
    if (!v || v->type == JSON_NULL)
        return true;
    if (v->type != JSON_STR)
        return false;
    text = json_get_str(v);
    if (!text[0])
        return true;
    if (!zcl_fleet_vitals_arch_clean(text))
        return false;
    snprintf(m->arch, sizeof m->arch, "%s", text);
    return true;
}

/* The remote reply: zcl.result.v1 with data zcl.fleet_vitals_read.v1.
 * GPU fields are optional so a slot older than this reading still parses. */
static bool vt_parse_reply(struct vt_machine *m)
{
    const char *start = strchr(m->capture, '{');
    struct json_value root = {0};
    if (!start || !json_read(&root, start, strlen(start)))
        return false;
    const struct json_value *data = root.type == JSON_OBJ ? json_get(&root, "data") : NULL;
    const char *schema = data && data->type == JSON_OBJ ? vt_str(data, "schema") : NULL;
    bool ok = schema && !strcmp(schema, "zcl.fleet_vitals_read.v1");
    if (ok) {
        struct zcl_fleet_vitals_now *now = &m->now;
        struct {
            const char *key;
            int64_t *dst;
        } map[] = {
            {"cpus", &now->cpus}, {"load1_centi", &now->load1_centi},
            {"load5_centi", &now->load5_centi}, {"load15_centi", &now->load15_centi},
            {"mem_total_mib", &now->mem_total_mib}, {"mem_avail_mib", &now->mem_avail_mib},
            {"mem_used_mib", &now->mem_used_mib}, {"disk_total_mib", &now->disk_total_mib},
            {"disk_used_mib", &now->disk_used_mib}, {"disk_free_mib", &now->disk_free_mib},
            {"uptime_s", &now->uptime_s}, {"jobs_running", &now->jobs_running},
            {"jobs_queued", &now->jobs_queued},
        };
        for (size_t i = 0; ok && i < sizeof map / sizeof map[0]; ++i) {
            *map[i].dst = vt_field(data, map[i].key);
            ok = *map[i].dst != -2;
        }
        const char *host = vt_str(data, "host");
        snprintf(now->host, sizeof now->host, "%s", host ? host : "");
        vt_read_utilization(m, data);
        if (ok)
            ok = vt_read_gpu(now, data);
        if (ok)
            ok = vt_read_arch(m, data);
    }
    json_free(&root);
    return ok;
}

static void vt_set_error(struct vt_machine *m, const char *code)
{
    m->reachable = false;
    snprintf(m->error, sizeof m->error, "%s", code);
}

/* The remote answered with a zcl.result error for a command it does not have
 * (a slot older than fleet vitals read). */
static bool vt_leaf_missing(const char *text)
{
    const char *start = strchr(text, '{');
    struct json_value root = {0};
    bool missing = false;
    if (start && json_read(&root, start, strlen(start)) && root.type == JSON_OBJ) {
        const char *code = vt_str(json_get(&root, "error"), "code");
        missing = code && !strcmp(code, "UNKNOWN_COMMAND");
    }
    json_free(&root);
    return missing;
}

static void vt_remote(struct vt_machine *m)
{
    char kex[] = "KexAlgorithms=sntrup761x25519-sha512@openssh.com";
    char connect[40], proxy[2300];
    int seconds = m->deadline_ms / 1000;
    snprintf(connect, sizeof connect, "ConnectTimeout=%d", seconds < 1 ? 1 : seconds);
    if (snprintf(proxy, sizeof proxy,
                 "ProxyCommand=%s ops mesh device host client --input-file=%s",
                 m->self, m->route) >= (int)sizeof proxy) {
        vt_set_error(m, "SPAWN_FAILED");
        return;
    }
    const char *const argv[] = {
        m->ssh, "-o", "BatchMode=yes", "-o", kex, "-o", "StrictHostKeyChecking=yes",
        "-o", "UpdateHostKeys=no", "-o", "ControlPath=none", "-o", connect, "-o", proxy, "--", m->alias,
        m->slot, "fleet", "vitals", "read", "--json", NULL};
    bool timed_out = false;
    int64_t begun = platform_time_monotonic_ms();
    int rc = zcl_spawn_capture_observed(argv, m->capture, VT_CAPTURE_MAX, m->deadline_ms, &timed_out);
    m->rtt_ms = platform_time_monotonic_ms() - begun;
    if (timed_out)
        vt_set_error(m, "DEADLINE");
    else if (rc < 0)
        vt_set_error(m, "SPAWN_FAILED");
    else if (vt_leaf_missing(m->capture))
        vt_set_error(m, "REMOTE_LEAF_MISSING");
    else if (rc != 0)
        vt_set_error(m, "REMOTE_EXIT");
    else if (!vt_parse_reply(m))
        vt_set_error(m, "BAD_REPLY");
    else
        m->reachable = true;
}

static bool vt_job(void *item)
{
    vt_remote(item);
    return true;
}

/* Local rows are measured now; a remote row is armed and returned true when
 * it needs an ssh run. */
static bool vt_arm(struct vt_machine *m, const char *ssh, const char *self,
                   const char *ssh_error, int deadline, struct zcl_command_reply *reply)
{
    m->cpu_busy_pct = -1;
    if (m->no_route) {
        vt_set_error(m, "NO_ROUTE");
        return false;
    }
    if (m->local) {
        zcl_fleet_vitals_measure(&m->now);
        zcl_fleet_vitals_measure_queue(&m->now);
        zcl_fleet_vitals_arch(m->arch, sizeof m->arch);
        m->reachable = true;
        return false;
    }
    if (ssh_error) {
        vt_set_error(m, ssh_error);
        return false;
    }
    m->ssh = ssh;
    m->self = self;
    m->deadline_ms = deadline;
    m->capture = zcl_reply_alloc(reply, VT_CAPTURE_MAX + 1, "vitals table capture");
    if (!m->capture)
        vt_set_error(m, "SPAWN_FAILED");
    return m->capture != NULL;
}

/* One worker per remote row, so every deadline runs at once. */
static void vt_run_jobs(void **jobs, size_t njobs)
{
    struct workpool pool;
    if (njobs == 0)
        return;
    if (workpool_init(&pool, (int)njobs, njobs, vt_job)) {
        (void)workpool_run(&pool, jobs, njobs);
        workpool_destroy(&pool);
        return;
    }
    for (size_t i = 0; i < njobs; ++i)
        vt_remote(jobs[i]);
}

static void vt_measure_all(struct vt_machine *m, size_t count, int deadline,
                           struct zcl_command_reply *reply)
{
    char self[1024], ssh[1100];
    const char *ssh_error = NULL;
    void *jobs[VT_MACHINES_MAX];
    size_t njobs = 0;
    if (!os_proc_exe_path(self, sizeof self) || !vt_path_valid(self))
        ssh_error = "SELF_UNRESOLVED";
    else if (!zcl_native_device_host_shell_resolve(getenv("PATH"), ssh, sizeof ssh))
        ssh_error = "SSH_UNRESOLVED";
    for (size_t i = 0; i < count; ++i)
        if (vt_arm(&m[i], ssh, self, ssh_error, deadline, reply))
            jobs[njobs++] = &m[i];
    vt_run_jobs(jobs, njobs);
}

/* ---- spare capacity ---------------------------------------------------- */

#define VT_COLS 10
#define VT_UTIL_CELLS 10

/* Direct CPU busy share estimates idle cores. The load estimate can go
 * negative when the system has more work than CPUs. */
static void vt_spare(struct vt_machine *m)
{
    const struct zcl_fleet_vitals_now *n = &m->now;
    m->spare_centi = INT64_MIN;
    if (!m->reachable || m->age_s > 0 || n->cpus <= 0)
        return;
    if (m->cpu_busy_pct >= 0)
        m->spare_centi = n->cpus * (100 - m->cpu_busy_pct);
    else if (n->load1_centi >= 0)
        m->spare_centi = n->cpus * 100 - n->load1_centi;
}

/* More spare cores first, then shorter known queue, then label. */
static bool vt_ahead(const struct vt_machine *a, const struct vt_machine *b)
{
    if (a->spare_centi != b->spare_centi)
        return a->spare_centi > b->spare_centi;
    int64_t qa = a->now.jobs_queued, qb = b->now.jobs_queued;
    if (qa != qb) {
        if (qa < 0 || qb < 0)
            return qa >= 0;
        return qa < qb;
    }
    return strcmp(a->label, b->label) < 0;
}

/* Fills m[i].rank (1 = most spare) and order[] (rank order, then every
 * unranked machine in input order); returns the ranked count. */
static size_t vt_rank(struct vt_machine *m, size_t count, size_t order[VT_MACHINES_MAX])
{
    size_t ranked = 0;
    for (size_t i = 0; i < count; ++i) {
        vt_spare(&m[i]);
        m[i].rank = 0;
        if (m[i].spare_centi != INT64_MIN) {
            size_t at = ranked++;
            while (at > 0 && vt_ahead(&m[i], &m[order[at - 1]])) {
                order[at] = order[at - 1];
                --at;
            }
            order[at] = i;
        }
    }
    for (size_t r = 0; r < ranked; ++r)
        m[order[r]].rank = (int)r + 1;
    size_t next = ranked;
    for (size_t i = 0; i < count; ++i)
        if (!m[i].rank)
            order[next++] = i;
    return ranked;
}

/* ---- screen ------------------------------------------------------------ */

struct vt_cells {
    char cell[VT_MACHINES_MAX][VT_COLS][160];
};

static size_t vt_width(const char *s)
{
    size_t n = 0;
    for (; *s; ++s)
        if (((unsigned char)*s & 0xC0) != 0x80)
            ++n;
    return n;
}

static void vt_bar(char *out, size_t cap, int64_t used, int64_t total)
{
    int filled = total > 0 ? (int)((used * VT_BAR_CELLS + total / 2) / total) : 0;
    size_t len = 0;
    filled = filled < 0 ? 0 : filled > VT_BAR_CELLS ? VT_BAR_CELLS : filled;
    out[0] = '\0';
    for (int i = 0; i < VT_BAR_CELLS && len + 4 < cap; ++i)
        len += (size_t)snprintf(out + len, cap - len, "%s", i < filled ? "\xE2\x96\x88" : "\xE2\x96\x91");
}

static void vt_gib(char *out, size_t cap, int64_t mib)
{
    int64_t tenths = mib * 10 / 1024;
    snprintf(out, cap, "%lld.%lld", (long long)(tenths / 10), (long long)(tenths % 10));
}

/* A centi value as "12.34" or "-1.50". */
static void vt_centi(char *out, size_t cap, int64_t centi)
{
    const char *sign = centi < 0 ? "-" : "";
    uint64_t a = centi < 0 ? (uint64_t)0 - (uint64_t)centi : (uint64_t)centi;
    snprintf(out, cap, "%s%llu.%02llu", sign, (unsigned long long)(a / 100),
             (unsigned long long)(a % 100));
}

static const char *vt_route_reason(const struct vt_machine *m)
{
    switch (m->pairing) {
    case PAIR_ROUTE_EXPIRED: return "latest tunnel pairing expired";
    case PAIR_ROUTE_REVOKED: return "latest tunnel pairing revoked";
    case PAIR_ROUTE_UNREADABLE: return "latest tunnel pairing unreadable";
    default: return "no tunnel route configured";
    }
}

static void vt_fill_unreached(const struct vt_machine *m, char c[VT_COLS][160])
{
    if (m->no_route) {
        snprintf(c[5], 160, "\xC2\xB7\xC2\xB7 no tunnel route \xC2\xB7\xC2\xB7");
        snprintf(c[6], 160, "%s", vt_route_reason(m));
    } else {
        snprintf(c[5], 160, "unreachable: %s", m->error);
    }
}

static void vt_fill_mem_disk(const struct zcl_fleet_vitals_now *n, char c[VT_COLS][160])
{
    char bar[96], a[24], b[24];
    snprintf(c[5], 160, "-");
    snprintf(c[6], 160, "-");
    if (n->mem_total_mib > 0 && n->mem_used_mib >= 0) {
        vt_bar(bar, sizeof bar, n->mem_used_mib, n->mem_total_mib);
        vt_gib(a, sizeof a, n->mem_used_mib);
        vt_gib(b, sizeof b, n->mem_total_mib);
        snprintf(c[5], 160, "%s %s/%sG", bar, a, b);
    }
    if (n->disk_total_mib > 0 && n->disk_used_mib >= 0) {
        vt_bar(bar, sizeof bar, n->disk_used_mib, n->disk_total_mib);
        vt_gib(a, sizeof a, n->disk_used_mib);
        vt_gib(b, sizeof b, n->disk_total_mib);
        snprintf(c[6], 160, "%s %s/%sG %lld%%", bar, a, b,
                 (long long)((n->disk_used_mib * 100 + n->disk_total_mib / 2) / n->disk_total_mib));
    }
}

static void vt_fill_utilization(const struct vt_machine *m, char out[160])
{
    char bar[] = "[----------]";
    const char *status = !m->reachable ? "offline" : m->age_s > 0 ? "stale" : NULL;
    if (status) {
        snprintf(out, 160, "%s %s", bar, status);
        return;
    }
    int64_t pct = m->cpu_busy_pct;
    const char *source = "CPU";
    if (pct < 0) {
        const struct zcl_fleet_vitals_now *n = &m->now;
        if (n->cpus <= 0 || n->load1_centi < 0) {
            snprintf(out, 160, "%s unknown", bar);
            return;
        }
        pct = (n->load1_centi + n->cpus / 2) / n->cpus;
        source = "load1/cpus";
    }
    size_t filled = pct >= 100 ? VT_UTIL_CELLS : (size_t)((pct * VT_UTIL_CELLS + 50) / 100);
    memset(bar + 1, '#', filled);
    snprintf(out, 160, "%s %lld%% %s", bar, (long long)pct, source);
}

static void vt_fill_cells(const struct vt_machine *m, char c[VT_COLS][160])
{
    snprintf(c[0], 160, "%s", m->label);
    for (size_t k = 1; k < VT_COLS - 1; ++k)
        snprintf(c[k], 160, "-");
    vt_fill_utilization(m, c[9]);
    if (m->no_route || !m->reachable) {
        vt_fill_unreached(m, c);
        return;
    }
    snprintf(c[8], 160, "%lld", (long long)m->rtt_ms);
    if (m->age_s > 0) {
        snprintf(c[7], 160, "%llds stale", (long long)m->age_s);
        return;
    }
    const struct zcl_fleet_vitals_now *n = &m->now;
    if (n->cpus >= 0)
        snprintf(c[1], 160, "%lld", (long long)n->cpus);
    if (n->load1_centi >= 0)
        vt_centi(c[2], 160, n->load1_centi);
    if (m->spare_centi != INT64_MIN)
        vt_centi(c[3], 160, m->spare_centi);
    if (n->jobs_running >= 0 && n->jobs_queued >= 0)
        snprintf(c[4], 160, "%lld run %lld wait", (long long)n->jobs_running,
                 (long long)n->jobs_queued);
    vt_fill_mem_disk(n, c);
    snprintf(c[7], 160, "0s live");
}

static void vt_put(char *out, size_t cap, size_t *len, const char *s)
{
    size_t n = strlen(s);
    if (*len + n < cap) {
        memcpy(out + *len, s, n + 1);
        *len += n;
    }
}

static void vt_rule(char *out, size_t cap, size_t *len, const size_t w[VT_COLS],
                    const char *l, const char *mid, const char *r)
{
    vt_put(out, cap, len, l);
    for (size_t c = 0; c < VT_COLS; ++c) {
        for (size_t i = 0; i < w[c] + 2; ++i)
            vt_put(out, cap, len, "\xE2\x94\x80");
        vt_put(out, cap, len, c == VT_COLS - 1 ? r : mid);
    }
    vt_put(out, cap, len, "\n");
}

static void vt_row(char *out, size_t cap, size_t *len, const size_t w[VT_COLS],
                   char c[VT_COLS][160])
{
    for (size_t k = 0; k < VT_COLS; ++k) {
        vt_put(out, cap, len, "\xE2\x94\x82 ");
        vt_put(out, cap, len, c[k]);
        for (size_t i = vt_width(c[k]); i < w[k]; ++i)
            vt_put(out, cap, len, " ");
        vt_put(out, cap, len, " ");
    }
    vt_put(out, cap, len, "\xE2\x94\x82\n");
}

/* An unknown queue makes an equal-spare comparison ambiguous unless a
 * known empty queue is present: no valid queue can be shorter than zero. */
static bool vt_queue_ambiguous(const struct vt_machine *m,
                               const size_t order[VT_MACHINES_MAX], size_t ranked)
{
    bool unknown = false, empty = false;
    size_t tied = 0;
    int64_t top = m[order[0]].spare_centi;
    for (size_t i = 0; i < ranked && m[order[i]].spare_centi == top; ++i) {
        ++tied;
        unknown = unknown || m[order[i]].now.jobs_queued < 0;
        empty = empty || m[order[i]].now.jobs_queued == 0;
    }
    return tied > 1 && unknown && !empty;
}

/* The machine to recommend, or NULL. A recommendation needs a comparison (two
 * or more measured machines) and real headroom (spare cores above zero). */
static const struct vt_machine *vt_best(const struct vt_machine *m,
                                        const size_t order[VT_MACHINES_MAX], size_t ranked)
{
    if (ranked < 2 || m[order[0]].spare_centi <= 0 ||
        vt_queue_ambiguous(m, order, ranked))
        return NULL;
    return &m[order[0]];
}

/* The line an agent acts on. It names a machine only when vt_best does. */
static void vt_advice(const struct vt_machine *m, size_t count, const size_t order[VT_MACHINES_MAX],
                      size_t ranked, char *out, size_t cap)
{
    if (ranked == 0) {
        snprintf(out, cap, "no machine has a usable measurement, so none is recommended");
        return;
    }
    if (ranked == 1) {
        snprintf(out, cap,
                 "only %s was measured, so nothing was compared and no machine is recommended; "
                 "to compare, run z23 fleet vitals table --machines=roster "
                 "(custom JSON machines[] entries are also accepted)",
                 m[order[0]].label);
        return;
    }
    const struct vt_machine *best = vt_best(m, order, ranked);
    if (!best && m[order[0]].spare_centi > 0) {
        snprintf(out, cap, "equal spare capacity with an unknown queue; no machine is recommended");
        return;
    }
    if (!best) {
        snprintf(out, cap, "no measured machine has spare capacity (%zu compared), so none is recommended",
                 ranked);
        return;
    }
    char spare[32];
    vt_centi(spare, sizeof spare, best->spare_centi);
    snprintf(out, cap, "most spare capacity: %s (%s spare cores of %lld, measured now)%s",
             best->label, spare, (long long)best->now.cpus,
             count > ranked ? "; machines without a measurement are listed last, not ranked" : "");
}

static void vt_screen(const struct vt_machine *m, size_t count, const size_t order[VT_MACHINES_MAX],
                      const char *advice, char *out, size_t cap, struct zcl_command_reply *reply)
{
    static const char *const heads[VT_COLS] = {
        "machine", "cpus", "load1", "spare cores", "build queue",
        "memory used/total G", "disk used/total G pct", "age", "rtt ms", "utilization"};
    struct vt_cells *cells = zcl_reply_alloc(reply, sizeof *cells, "vitals table cells");
    size_t len = 0, w[VT_COLS];
    out[0] = '\0';
    if (!cells)
        return;
    for (size_t c = 0; c < VT_COLS; ++c)
        w[c] = vt_width(heads[c]);
    for (size_t i = 0; i < count; ++i) {
        vt_fill_cells(&m[order[i]], cells->cell[i]);
        for (size_t c = 0; c < VT_COLS; ++c)
            if (vt_width(cells->cell[i][c]) > w[c])
                w[c] = vt_width(cells->cell[i][c]);
    }
    char head[VT_COLS][160];
    for (size_t c = 0; c < VT_COLS; ++c)
        snprintf(head[c], 160, "%s", heads[c]);
    vt_rule(out, cap, &len, w, "\xE2\x94\x8C", "\xE2\x94\xAC", "\xE2\x94\x90");
    vt_row(out, cap, &len, w, head);
    vt_rule(out, cap, &len, w, "\xE2\x94\x9C", "\xE2\x94\xBC", "\xE2\x94\xA4");
    for (size_t i = 0; i < count; ++i)
        vt_row(out, cap, &len, w, cells->cell[i]);
    vt_rule(out, cap, &len, w, "\xE2\x94\x94", "\xE2\x94\xB4", "\xE2\x94\x98");
    size_t up = 0;
    char total[64];
    for (size_t i = 0; i < count; ++i)
        up += m[i].reachable ? 1u : 0u;
    snprintf(total, sizeof total, "%zu/%zu machines reachable\n", up, count);
    vt_put(out, cap, &len, total);
    vt_put(out, cap, &len,
           "live readings were measured during this call (age 0s); stale readings are unranked\n");
    vt_put(out, cap, &len, advice);
    vt_put(out, cap, &len, "\n");
}

/* ---- rows -------------------------------------------------------------- */

static bool vt_push(struct json_value *obj, const char *key, int64_t value)
{
    if (value >= 0)
        return json_push_kv_int(obj, key, value);
    struct json_value null = {0};
    json_set_null(&null);
    bool ok = json_push_kv(obj, key, &null);
    json_free(&null);
    return ok;
}

static bool vt_push_load_cpu(struct json_value *row, const struct vt_machine *m)
{
    const struct zcl_fleet_vitals_now *n = &m->now;
    bool ok = json_push_kv_str(row, "host", n->host) && vt_push(row, "rtt_ms", m->rtt_ms) &&
              vt_push(row, "cpus", n->cpus) && vt_push(row, "load1_centi", n->load1_centi) &&
              vt_push(row, "load5_centi", n->load5_centi) &&
              vt_push(row, "load15_centi", n->load15_centi) &&
              vt_push(row, "jobs_running", n->jobs_running) &&
              vt_push(row, "jobs_queued", n->jobs_queued);
    /* spare may be negative (over-committed), so it is not clamped to null */
    struct json_value null = {0};
    json_set_null(&null);
    if (ok)
        ok = m->spare_centi == INT64_MIN ? json_push_kv(row, "spare_cores_centi", &null) :
             json_push_kv_int(row, "spare_cores_centi", m->spare_centi);
    json_free(&null);
    int64_t load_per_core = n->cpus > 0 && n->load1_centi >= 0 ? n->load1_centi / n->cpus : -1;
    return ok && vt_push(row, "load1_per_core_centi", load_per_core) &&
           vt_push(row, "spare_rank", m->rank ? m->rank : -1);
}

static bool vt_push_mem_disk(struct json_value *row, const struct zcl_fleet_vitals_now *n)
{
    return vt_push(row, "mem_total_mib", n->mem_total_mib) &&
           vt_push(row, "mem_avail_mib", n->mem_avail_mib) &&
           vt_push(row, "mem_used_mib", n->mem_used_mib) &&
           vt_push(row, "disk_total_mib", n->disk_total_mib) &&
           vt_push(row, "disk_used_mib", n->disk_used_mib) &&
           vt_push(row, "disk_free_mib", n->disk_free_mib) && vt_push(row, "uptime_s", n->uptime_s);
}

static const char *vt_transport(const struct vt_machine *m)
{
    if (m->local)
        return "local";
    if (m->no_route)
        return "unrouted";
    return "ssh_tunnel";
}

static const char *vt_link_health(const struct vt_machine *m)
{
    if (m->local)
        return "local";
    if (m->no_route)
        return "unrouted";
    if (!m->reachable)
        return "unreachable";
    if (m->rtt_ms < 50)
        return "fast";
    if (m->rtt_ms < 250)
        return "moderate";
    return "slow";
}

static const char *vt_unreachable_reason(const char *error)
{
    if (!strcmp(error, "DEADLINE"))
        return "probe deadline exceeded";
    if (!strcmp(error, "SPAWN_FAILED"))
        return "ssh spawn failed";
    if (!strcmp(error, "REMOTE_EXIT"))
        return "remote command exited non-zero";
    if (!strcmp(error, "BAD_REPLY"))
        return "remote reply was not a vitals reading";
    if (!strcmp(error, "SSH_UNRESOLVED"))
        return "ssh client was not found";
    if (!strcmp(error, "SELF_UNRESOLVED"))
        return "this binary path could not be resolved";
    if (!strcmp(error, "REMOTE_LEAF_MISSING"))
        return "remote host does not provide fleet vitals read";
    if (!strcmp(error, "NO_ROUTE"))
        return "no tunnel route configured";
    return "remote host unreachable";
}

static bool vt_reason_clear(const struct vt_machine *m)
{
    return m->local || (m->reachable && !m->no_route && m->rtt_ms < 50);
}

static const char *vt_slow_reason(const struct vt_machine *m)
{
    if (vt_reason_clear(m))
        return NULL;
    if (m->no_route)
        return vt_route_reason(m);
    if (m->reachable && m->rtt_ms < 250)
        return "moderate round-trip latency (50-249ms)";
    if (m->reachable)
        return "high round-trip latency (>=250ms)";
    return vt_unreachable_reason(m->error);
}

static bool vt_push_null(struct json_value *obj, const char *key)
{
    struct json_value null = {0};
    json_set_null(&null);
    bool ok = json_push_kv(obj, key, &null);
    json_free(&null);
    return ok;
}

static bool vt_push_link(struct json_value *row, const struct vt_machine *m)
{
    const char *reason = vt_slow_reason(m);
    bool ok = json_push_kv_str(row, "transport", vt_transport(m)) &&
              json_push_kv_str(row, "link_health", vt_link_health(m));
    if (!ok)
        return false;
    if (reason)
        return json_push_kv_str(row, "slow_reason", reason);
    return vt_push_null(row, "slow_reason");
}

/* Unreached rows report the same absent reading an older peer omits. */
static bool vt_push_gpu(struct json_value *row, const struct vt_machine *m)
{
    const struct zcl_fleet_vitals_now *n = &m->now;
    int count = 0;
    bool available = false;
    const char *vendor = "none";
    int64_t vram = -1;
    if (m->reachable) {
        count = n->gpu_count;
        available = n->gpu_available;
        vendor = n->gpu_vendor[0] ? n->gpu_vendor : "none";
        vram = n->gpu_vram_mb;
    }
    return json_push_kv_int(row, "gpu_count", count) &&
           json_push_kv_bool(row, "gpu_available", available) &&
           json_push_kv_str(row, "gpu_vendor", vendor) &&
           vt_push(row, "gpu_vram_mb", vram);
}

/* The arch dev.fleet.job's required_arch compares: the peer's canonical
 * string when a live reading carried one, null when no reading arrived
 * (unreachable, no_route) or an older slot omitted it. Never fabricated. */
static bool vt_push_arch(struct json_value *row, const struct vt_machine *m)
{
    if (m->reachable && m->arch[0])
        return json_push_kv_str(row, "arch", m->arch);
    return vt_push_null(row, "arch");
}

static bool vt_row_json(const struct vt_machine *m, struct json_value *rows)
{
    struct json_value row = {0};
    json_set_object(&row);
    bool ok = json_push_kv_str(&row, "label", m->label) &&
              json_push_kv_str(&row, "source", m->local ? "local" : m->no_route ? "no_route" : "live") &&
              json_push_kv_bool(&row, "reachable", m->reachable);
    if (ok && !m->reachable)
        ok = json_push_kv_str(&row, "error", m->error);
    else if (ok)
        ok = json_push_kv_int(&row, "age_s", m->age_s) && vt_push_load_cpu(&row, m) &&
             vt_push_mem_disk(&row, &m->now);
    ok = ok && vt_push_gpu(&row, m) && vt_push_arch(&row, m) && vt_push_link(&row, m) &&
         json_push_back(rows, &row);
    json_free(&row);
    return ok;
}

static const char k_vt_implicit_note[] =
    "No machines were given, so only this box is shown. To compare your fleet, run "
    "z23 fleet vitals table --machines=roster. Custom JSON machines[] entries "
    "{label, route_file, slot, host_alias} (zcl.fleet_vitals_table_input.v1) are also accepted; "
    "each remote machine is then measured live over its host tunnel. This command reads only "
    "numbers measured during this call and never reads recorded fleet vitals ledger rows; with "
    "fewer than two measured machines nothing is compared and no machine is recommended.";

/* Cluster-wide GPU readiness over the measured rows: how many reachable
 * machines have a GPU, how many devices they hold in total, and the largest
 * known VRAM. A machine contributes only when it is reachable and reports
 * gpu_available with a positive gpu_count; unknown VRAM (<= 0) never raises
 * the max, and the device total saturates at INT64_MAX instead of wrapping
 * or silently dropping a row that would overflow it. */
static int64_t vt_gpu_sat_add(int64_t acc, int64_t add)
{
    if (add > INT64_MAX - acc)
        return INT64_MAX;
    return acc + add;
}

static void vt_gpu_summary(const struct vt_machine *m, size_t count,
                           int64_t *machines_out, int64_t *gpus_out,
                           int64_t *max_vram_out)
{
    *machines_out = 0;
    *gpus_out = 0;
    *max_vram_out = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!m[i].reachable || !m[i].now.gpu_available || m[i].now.gpu_count <= 0)
            continue;
        *machines_out += 1;
        *gpus_out = vt_gpu_sat_add(*gpus_out, m[i].now.gpu_count);
        if (m[i].now.gpu_vram_mb > *max_vram_out)
            *max_vram_out = m[i].now.gpu_vram_mb;
    }
}

#if defined(ZCL_TESTING)
/* Pure-data seams for the cluster GPU summary, declared extern only in
 * tests/harness/src/test_fleet_vitals_table.c (the seam pattern
 * zcl_test_library_received_model already uses). The flat arrays build an
 * in-memory machine table holding just the four fields vt_gpu_summary
 * reads, so the reachable guard is provable without an ssh round trip;
 * the saturating add is exposed with int64 operands, which the int
 * gpu_count field cannot reach on its own. */
void zcl_test_fleet_vitals_gpu_summary(const bool *reachable, const bool *gpu_available,
                                       const int *gpu_count, const int64_t *gpu_vram_mb,
                                       size_t count, int64_t *machines_out,
                                       int64_t *gpus_out, int64_t *max_vram_out)
{
    struct vt_machine m[VT_MACHINES_MAX] = {0};
    if (count > VT_MACHINES_MAX)
        count = VT_MACHINES_MAX;
    for (size_t i = 0; i < count; ++i) {
        m[i].reachable = reachable[i];
        m[i].now.gpu_available = gpu_available[i];
        m[i].now.gpu_count = gpu_count[i];
        m[i].now.gpu_vram_mb = gpu_vram_mb[i];
    }
    vt_gpu_summary(m, count, machines_out, gpus_out, max_vram_out);
}

int64_t zcl_test_fleet_vitals_gpu_sat_add(int64_t acc, int64_t add)
{
    return vt_gpu_sat_add(acc, add);
}
#endif /* ZCL_TESTING */

static bool vt_push_gpu_summary(struct json_value *data, int64_t machines,
                                int64_t gpus, int64_t max_vram)
{
    return json_push_kv_int(data, "gpu_machines_available", machines) &&
           json_push_kv_int(data, "gpu_total_count", gpus) &&
           json_push_kv_int(data, "gpu_max_vram_mb", max_vram);
}

static bool vt_summary_json(struct json_value *data, const struct vt_machine *m,
                            size_t count, bool implicit, bool roster_mode,
                            bool roster_available,
                            const size_t order[VT_MACHINES_MAX], size_t ranked,
                            const char *advice)
{
    struct json_value null = {0};
    json_set_null(&null);
    const struct vt_machine *best = vt_best(m, order, ranked);
    int64_t gpu_machines = 0, gpu_total = 0, gpu_max_vram = 0;
    vt_gpu_summary(m, count, &gpu_machines, &gpu_total, &gpu_max_vram);
    bool ok = best ? json_push_kv_str(data, "best", best->label)
                     : json_push_kv(data, "best", &null);
    json_free(&null);
    ok = ok && json_push_kv_str(data, "advice", advice) &&
         json_push_kv_str(data, "age_note",
                          "live readings were measured during this call (age_s 0); stale readings are unranked") &&
         (!implicit || json_push_kv_str(data, "note", k_vt_implicit_note));
    if (ok && roster_mode)
        ok = json_push_kv_bool(data, "roster_available", roster_available);
    return ok && vt_push_gpu_summary(data, gpu_machines, gpu_total, gpu_max_vram);
}

void zcl_native_handle_fleet_vitals_table(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!reply)
        return;
    zcl_command_reply_init(reply, "zcl.fleet_vitals_table.v1");
    struct vt_machine *m = zcl_reply_alloc(reply, VT_MACHINES_MAX * sizeof *m, "vitals table machines");
    char *screen = zcl_reply_alloc(reply, 16384, "vitals table screen");
    size_t count = 0;
    int deadline = VT_DEADLINE_DEFAULT;
    bool roster_mode = false, roster_available = false;
    if (!m || !screen) {
        vt_refuse(reply, "TABLE_ALLOC",
                  "Not enough memory to build the machine table. Free some memory, then retry.",
                  "alloc");
    } else if (vt_input(request, m, &count, &deadline, &roster_mode, &roster_available, reply)) {
        vt_measure_all(m, count, deadline, reply);
        size_t order[VT_MACHINES_MAX];
        size_t ranked = vt_rank(m, count, order);
        char advice[256];
        vt_advice(m, count, order, ranked, advice, sizeof advice);
        struct json_value rows = {0};
        json_set_array(&rows);
        bool ok = true;
        for (size_t i = 0; ok && i < count; ++i)
            ok = vt_row_json(&m[i], &rows);
        vt_screen(m, count, order, advice, screen, 16384, reply);
        ok = ok && json_push_kv_str(&reply->data, "schema", "zcl.fleet_vitals_table.v1") &&
             json_push_kv(&reply->data, "rows", &rows) &&
             vt_summary_json(&reply->data, m, count, m[0].implicit, roster_mode,
                             roster_available, order, ranked, advice) &&
             json_push_kv_str(&reply->data, "screen", screen);
        json_free(&rows);
        if (ok) {
            reply->status = ZCL_COMMAND_STATUS_PASSED;
            reply->exit_code = ZCL_COMMAND_EXIT_OK;
        } else {
            vt_refuse(reply, "TABLE_ALLOC",
                      "Not enough memory to prepare the machine table response. Free some memory, then retry.",
                      "alloc");
        }
    }
}
