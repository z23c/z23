/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Acceptance for dev.ship phase 1 (tools/command/native_dev_ship.c) and its
 * parity with `tools/ship.sh --dry-run`.
 *
 * Every case runs against one throwaway git repository with a local bare
 * origin under the test tmpdir. The repository carries committed copies of
 * tools/ship.sh, the four libraries it sources and tools/dev/source-identity.sh,
 * because ship.sh only ever acts on the checkout it lives in. Both programs
 * see the same fixture state and must agree on the refusal class, the
 * persistent-schema one-way verdict, whether the gate is banked, the target
 * names and the source id.
 *
 * ship.sh runs with an explicit environment: HOME, ZCL_SCRATCH_DIR and
 * TMPDIR inside the tmpdir, and PATH led by generated stand-ins for ssh and
 * systemctl, so its dry run reaches no host and no service. The ssh
 * stand-in logs every call; the last case proves it was only ever asked
 * about the two fixture aliases. The systemctl stand-in answers with a
 * process the last case runs in place of the daemon, its environment
 * carrying the build-commit key the rollback gate reads. Ahead-checkout
 * cases also run the actual
 * shell entry point without --dry-run and verify the bare remote is unchanged.
 * Preparation uses SHIP_MAKE; a refusing make stand-in blocks later builds. */

#include "test/test_core.h"

#include "command/native_command.h"
#include "command/ship_schema_rule.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "util/spawn.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32) || defined(__APPLE__)
int test_dev_ship(void);
int test_dev_ship(void)
{
    printf("test_dev_ship: skipped (ship.sh needs bash 4 and Linux)\n");
    return 0;
}
#else
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define DSX_PATH 768
#define DSX_ENV_MAX 16
#define DSX_HOSTS "shipfix-a shipfix-p shipfix-b"
#define DSX_PROOF "shipfix-p"
#define DSX_SCHEMA_FILE "engine/models/src/database_fixture.c"
#define DSX_SCHEMA_HEADER "engine/models/include/models/database.h"
#define DSX_DDL "CREATE TABLE fixture(a);\n"

static const char *const dsx_copied[] = {
    "tools/ship.sh",
    "tools/scripts/source_identity_lib.sh",
    "tools/scripts/tor_provenance_lib.sh",
    "tools/scripts/ship_progress_lib.sh",
    "tools/dev/source-identity.sh",
};

static const char *const dsx_tor_archives[] = {
    "vendor/tor/libtor.a",
    "vendor/tor/src/ext/ed25519/donna/libed25519_donna.a",
    "vendor/tor/src/ext/ed25519/ref10/libed25519_ref10.a",
    "vendor/tor/src/ext/keccak-tiny/libkeccak-tiny.a",
};

/* ssh stand-in: answers the preflight probes and the dry-run executable
 * read; every other remote command (the fleet status read) fails. */
static const char dsx_ssh_shim[] =
    "#!/bin/sh\n"
    "printf '%s\\n' \"$*\" >> \"$SHIP_FIXTURE_SSH_LOG\"\n"
    "case \"$*\" in\n"
    "  *cpuinfo*) printf '%s||2.99\\n' \"$(uname -m)\"; exit 0 ;;\n"
    "  *ZCL_AGENT_EXPECT_BUILD_COMMIT*) cat \"$HOME/ship-prior\"; exit $? ;;\n"
    "  *readlink*) printf '/opt/shipfix/zclassic23\\n'; exit 0 ;;\n"
    "  *' true') exit 0 ;;\n"
    "esac\n"
    "exit 1\n";

/* systemctl stand-in: answers MainPID with the stand-in node the test is
 * running (SHIP_FIXTURE_NODE_PID, see dsx_node_run) when there is one, and
 * no service otherwise. ship.sh reads the daemon's identity from that
 * process's environment, exactly as it reads the real daemon's. */
static const char dsx_systemctl_shim[] =
    "#!/bin/sh\n"
    "case \"$*\" in\n"
    "  *' show z23-node -p MainPID --value')\n"
    "    if [ -n \"${SHIP_FIXTURE_NODE_PID:-}\" ]; then\n"
    "        printf '%s\\n' \"$SHIP_FIXTURE_NODE_PID\"; exit 0\n"
    "    fi ;;\n"
    "esac\n"
    "exit 1\n";

struct dsx {
    char base[512];
    char repo[DSX_PATH], origin[DSX_PATH], home[DSX_PATH];
    char scratch[DSX_PATH], tmp[DSX_PATH], shim[DSX_PATH];
    char ssh_log[DSX_PATH];
    char *saved_home, *saved_tmp;
};

struct dsx_call {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

/* What one `ship.sh --dry-run` printed, reduced to the compared facts. */
struct dsx_sh {
    int rc;
    char cls[40];
    bool banked;
    bool pushing_first;
    bool forward_only;
    char hosts[256];
    char source16[17];
    char text[65536];
};

/* ── fixture plumbing ───────────────────────────────────────────────────── */

static void dsx_die(const char *what, const char *path)
{
    fprintf(stderr, "dev_ship fixture: %s %s\n", what, path);
    abort();
}

static void dsx_mkdirs(const char *path)
{
    char buf[DSX_PATH];
    (void)snprintf(buf, sizeof(buf), "%s", path);
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        (void)mkdir(buf, 0700);
        *p = '/';
    }
    (void)mkdir(buf, 0700);
}

static void dsx_write(const char *path, const char *text, mode_t mode)
{
    char dir[DSX_PATH];
    (void)snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash)
        *slash = '\0';
    dsx_mkdirs(dir);
    FILE *fp = fopen(path, "w");
    if (!fp)
        dsx_die("cannot write", path);
    (void)fputs(text, fp);
    (void)fclose(fp);
    (void)chmod(path, mode);
}

static char *dsx_slurp(const char *path)
{
    FILE *fp = fopen(path, "rb");
    char *buf;
    long n;
    if (!fp)
        dsx_die("cannot read", path);
    (void)fseek(fp, 0, SEEK_END);
    n = ftell(fp);
    (void)fseek(fp, 0, SEEK_SET);
    buf = calloc(1, (size_t)n + 1);
    if (!buf || fread(buf, 1, (size_t)n, fp) != (size_t)n)
        dsx_die("cannot load", path);
    (void)fclose(fp);
    return buf;
}

static void dsx_copy_into_repo(const struct dsx *fx, const char *rel)
{
    char dst[DSX_PATH + 128];
    char *text = dsx_slurp(rel);
    (void)snprintf(dst, sizeof(dst), "%s/%s", fx->repo, rel);
    dsx_write(dst, text, 0755);
    free(text);
}

/* A built binary, byte for byte (dsx_slurp stops a copy at a NUL): the
 * rollback gate ship.sh's legs call, which the group's BUILD_NEED row built. */
static void dsx_copy_binary_into_repo(const struct dsx *fx, const char *rel)
{
    char dst[DSX_PATH + 128];
    char buf[65536];
    size_t n;
    FILE *in = fopen(rel, "rb"), *out;
    if (!in)
        dsx_die("cannot read (the group's build need builds it):", rel);
    (void)snprintf(dst, sizeof(dst), "%s/%s", fx->repo, rel);
    dsx_write(dst, "", 0755);
    out = fopen(dst, "wb");
    if (!out)
        dsx_die("cannot write", dst);
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0)
        if (fwrite(buf, 1, n, out) != n)
            dsx_die("cannot write", dst);
    (void)fclose(in);
    (void)fclose(out);
}

static int dsx_run(const char *cwd, const char *const argv[], char *out,
                   size_t cap)
{
    char sink[256];
    bool timed_out = false;
    int rc = zcl_spawn_capture_in_dir_observed(argv, cwd, out ? out : sink,
                                               out ? cap : sizeof(sink),
                                               120000, &timed_out);
    return timed_out ? -1 : rc;
}

/* git in the fixture checkout; argv after "git -C <repo>". */
static void dsx_git(const struct dsx *fx, const char *const args[])
{
    const char *argv[16] = { "git", "-C", fx->repo };
    size_t n = 3;
    for (size_t i = 0; args[i] && n < 15; i++)
        argv[n++] = args[i];
    argv[n] = NULL;
    if (dsx_run(fx->base, argv, NULL, 0) != 0)
        dsx_die("git failed:", args[0]);
}

/* The fixture commits with an ephemeral identity, unsigned and without
 * hooks: nothing is written to any git config. A GIT_DIR inherited from
 * the environment (a hook exports one) would otherwise turn the fixture's
 * git init into a no-op on a real repository, and every config write
 * after it would land in that repository's shared .git/config. */
static void dsx_commit(const struct dsx *fx, const char *msg)
{
    char hooks[DSX_PATH + 32];
    (void)snprintf(hooks, sizeof(hooks), "core.hooksPath=%s/nohooks", fx->base);
    dsx_git(fx, (const char *const[]){ "add", "-A", NULL });
    dsx_git(fx, (const char *const[]){ "-c", "user.name=fixture",
                                       "-c", "user.email=fixture@ship.example",
                                       "-c", "commit.gpgsign=false",
                                       "-c", hooks,
                                       "commit", "-q", "-m", msg, NULL });
}

/* Ignored build/ and vendor/ outputs ship.sh's tor preflight reads: the four
 * archives and a provenance stand-in that accepts them. */
static void dsx_tor_outputs(const struct dsx *fx)
{
    char path[DSX_PATH + 128];
    for (size_t i = 0; i < sizeof(dsx_tor_archives) / sizeof(*dsx_tor_archives);
         i++) {
        (void)snprintf(path, sizeof(path), "%s/%s", fx->repo,
                       dsx_tor_archives[i]);
        dsx_write(path, "fixture archive\n", 0644);
    }
    (void)snprintf(path, sizeof(path), "%s/build/bin/z23-tor-provenance",
                   fx->repo);
    dsx_write(path, "#!/bin/sh\nexit 0\n", 0755);
    (void)snprintf(path, sizeof(path), "%s/vendor/tor/.provenance", fx->repo);
    dsx_write(path, "fixture provenance\n", 0644);
}

static void dsx_shims(const struct dsx *fx)
{
    char path[DSX_PATH + 32];
    (void)snprintf(path, sizeof(path), "%s/ssh", fx->shim);
    dsx_write(path, dsx_ssh_shim, 0755);
    (void)snprintf(path, sizeof(path), "%s/systemctl", fx->shim);
    dsx_write(path, dsx_systemctl_shim, 0755);
    (void)snprintf(path, sizeof(path), "%s/hardlink", fx->shim);
    dsx_write(path, "#!/bin/sh\necho 0\n", 0755);
    (void)snprintf(path, sizeof(path), "%s/make", fx->shim);
    dsx_write(path, "#!/bin/sh\nexit 97\n", 0755);
}

static void dsx_paths(struct dsx *fx)
{
    test_make_tmpdir(fx->base, sizeof(fx->base), "dev_ship", "t");
    (void)snprintf(fx->repo, sizeof(fx->repo), "%s/repo", fx->base);
    (void)snprintf(fx->origin, sizeof(fx->origin), "%s/origin.git", fx->base);
    (void)snprintf(fx->home, sizeof(fx->home), "%s/home", fx->base);
    (void)snprintf(fx->scratch, sizeof(fx->scratch), "%s/scratch", fx->base);
    (void)snprintf(fx->tmp, sizeof(fx->tmp), "%s/tmp", fx->base);
    (void)snprintf(fx->shim, sizeof(fx->shim), "%s/shim", fx->base);
    (void)snprintf(fx->ssh_log, sizeof(fx->ssh_log), "%s/ssh.log", fx->base);
    dsx_mkdirs(fx->home);
    dsx_mkdirs(fx->scratch);
    dsx_mkdirs(fx->tmp);
    dsx_mkdirs(fx->repo);
}

static void dsx_fixture(struct dsx *fx)
{
    char path[DSX_PATH + 32];
    const char *bare[] = { "git", "init", "-q", "--bare", "-b", "main",
                           fx->origin, NULL };
    const char *init[] = { "git", "init", "-q", "-b", "main", fx->repo, NULL };
    /* See dsx_commit: the fixture's git must never resolve to a repository
     * of its own through the environment. */
    (void)unsetenv("GIT_DIR");
    (void)unsetenv("GIT_COMMON_DIR");
    (void)unsetenv("GIT_WORK_TREE");
    (void)unsetenv("GIT_INDEX_FILE");
    if (dsx_run(fx->base, bare, NULL, 0) != 0 ||
        dsx_run(fx->base, init, NULL, 0) != 0)
        dsx_die("git init failed in", fx->base);
    /* Its own repository before anything runs in it. */
    (void)snprintf(path, sizeof(path), "%s/.git", fx->repo);
    if (access(path, F_OK) != 0)
        dsx_die("fixture is not its own repository:", fx->repo);
    for (size_t i = 0; i < sizeof(dsx_copied) / sizeof(*dsx_copied); i++)
        dsx_copy_into_repo(fx, dsx_copied[i]);
    dsx_copy_binary_into_repo(fx, "build/bin/z23-ship-gate");
    (void)snprintf(path, sizeof(path), "%s/.gitignore", fx->repo);
    dsx_write(path, "/build/\n/vendor/\n", 0644);
    (void)snprintf(path, sizeof(path), "%s/README", fx->repo);
    dsx_write(path, "ship fixture v1\n", 0644);
    (void)snprintf(path, sizeof(path), "%s/" DSX_SCHEMA_HEADER, fx->repo);
    dsx_write(path, "#define NODE_DB_SCHEMA_LATEST 87\n", 0644);
    (void)snprintf(path, sizeof(path), "%s/" DSX_SCHEMA_FILE, fx->repo);
    dsx_write(path, DSX_DDL "int v;\n", 0644);
    dsx_commit(fx, "base");
    dsx_git(fx, (const char *const[]){ "remote", "add", "origin", fx->origin,
                                       NULL });
    dsx_git(fx, (const char *const[]){ "push", "-q", "origin", "HEAD:main",
                                       NULL });
    dsx_git(fx, (const char *const[]){ "fetch", "-q", "origin", NULL });
    dsx_tor_outputs(fx);
    dsx_shims(fx);
}

static char *dsx_save_env(const char *name)
{
    const char *v = getenv(name);
    return v ? strdup(v) : NULL;
}

static void dsx_restore_env(const char *name, char *saved)
{
    if (saved)
        (void)setenv(name, saved, 1);
    else
        (void)unsetenv(name);
    free(saved);
}

/* The in-process leaf sees the same HOME and TMPDIR ship.sh is given. */
static void dsx_env_enter(struct dsx *fx)
{
    fx->saved_home = dsx_save_env("HOME");
    fx->saved_tmp = dsx_save_env("TMPDIR");
    (void)setenv("HOME", fx->home, 1);
    (void)setenv("TMPDIR", fx->tmp, 1);
}

static void dsx_env_leave(struct dsx *fx)
{
    dsx_restore_env("HOME", fx->saved_home);
    dsx_restore_env("TMPDIR", fx->saved_tmp);
    (void)unsetenv("ZCL_SHIP_HOSTS");
    (void)unsetenv("ZCL_SHIP_REMOTE");
    (void)unsetenv("ZCL_SHIP_PROOF_SERVER");
    (void)unsetenv("ZCL_SHIP_ALLOW_PROOF_SERVER");
}

static void dsx_set_or_unset(const char *name, const char *value)
{
    if (value)
        (void)setenv(name, value, 1);
    else
        (void)unsetenv(name);
}

static void dsx_hosts(const char *hosts, const char *proof)
{
    (void)unsetenv("ZCL_SHIP_REMOTE");
    (void)unsetenv("ZCL_SHIP_ALLOW_PROOF_SERVER");
    dsx_set_or_unset("ZCL_SHIP_HOSTS", hosts);
    dsx_set_or_unset("ZCL_SHIP_PROOF_SERVER", proof);
}

/* ── dev.ship ───────────────────────────────────────────────────────────── */

/* flags: 'd' dry_run, 's' skip_gate, 'a' accept_one_way. */
static void dsx_ship_with_rollback(struct dsx_call *c, const struct dsx *fx,
                     const char *targets, const char *flags, const char *rollback)
{
    json_init(&c->input);
    json_set_object(&c->input);
    (void)json_push_kv_str(&c->input, "root", fx->repo);
    if (targets)
        (void)json_push_kv_str(&c->input, "targets", targets);
    (void)json_push_kv_bool(&c->input, "dry_run", strchr(flags, 'd') != NULL);
    (void)json_push_kv_bool(&c->input, "skip_gate", strchr(flags, 's') != NULL);
    (void)json_push_kv_bool(&c->input, "accept_one_way",
                            strchr(flags, 'a') != NULL);
    if (rollback) (void)json_push_kv_str(&c->input, "rollback_commit", rollback);
    memset(&c->request, 0, sizeof(c->request));
    c->request.input = &c->input;
    c->request.spec =
        zcl_command_registry_find(zcl_command_catalog(), "dev.fleet.ship", NULL);
    zcl_command_reply_init(&c->reply, "zcl.dev_ship.v1");
    zcl_native_handle_dev_ship(&c->request, &c->reply);
}
static void dsx_ship(struct dsx_call *c, const struct dsx *fx,
                     const char *targets, const char *flags)
{ dsx_ship_with_rollback(c, fx, targets, flags, NULL); }

static void dsx_end(struct dsx_call *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

static const struct json_value *dsx_at(const struct dsx_call *c,
                                       const char *path)
{
    char buf[128];
    const struct json_value *v = &c->reply.data;
    char *save = NULL;
    (void)snprintf(buf, sizeof(buf), "%s", path);
    for (char *k = strtok_r(buf, ".", &save); k && v;
         k = strtok_r(NULL, ".", &save))
        v = json_get(v, k);
    return v;
}

static const char *dsx_str(const struct dsx_call *c, const char *path)
{
    const struct json_value *v = dsx_at(c, path);
    return v && v->type == JSON_STR ? json_get_str(v) : "";
}

static bool dsx_bool(const struct dsx_call *c, const char *path)
{
    const struct json_value *v = dsx_at(c, path);
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

static int64_t dsx_int(const struct dsx_call *c, const char *path)
{
    const struct json_value *v = dsx_at(c, path);
    return v && v->type == JSON_INT ? json_get_int(v) : -12345;
}

/* The refusal class, or "" for a ready plan. */
static const char *dsx_class(const struct dsx_call *c)
{
    return dsx_str(c, "refusal.class");
}

static void dsx_join(const struct json_value *arr, const char *key, char *out,
                     size_t cap)
{
    size_t used = 0;
    out[0] = '\0';
    for (size_t i = 0; arr && arr->type == JSON_ARR && i < arr->num_children;
         i++) {
        const struct json_value *item = &arr->children[i];
        const struct json_value *v = key ? json_get(item, key) : item;
        int n = snprintf(out + used, cap - used, "%s%s", used ? " " : "",
                         v ? json_get_str(v) : "?");
        used += n > 0 && (size_t)n < cap - used ? (size_t)n : 0;
    }
}

static void dsx_host_names(const struct dsx_call *c, char *out, size_t cap)
{
    dsx_join(dsx_at(c, "hosts"), "name", out, cap);
}

static bool dsx_host_redacted(const struct dsx_call *c, size_t index)
{
    const struct json_value *hosts = dsx_at(c, "hosts");
    const struct json_value *v =
        hosts && hosts->type == JSON_ARR && index < hosts->num_children
            ? json_get(&hosts->children[index], "redacted")
            : NULL;
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

static void dsx_schema_files(const struct dsx_call *c, char *out, size_t cap)
{
    dsx_join(dsx_at(c, "schema_one_way.files"), NULL, out, cap);
}

/* The schema files the C planner lists for the fixture's HEAD against
 * origin/main, joined as dsx_join does. */
static void dsx_planner_files(const struct dsx *fx, char *out, size_t cap)
{
    struct dsx_call c;
    dsx_ship(&c, fx, "local", "d");
    dsx_schema_files(&c, out, cap);
    dsx_end(&c);
}

static bool dsx_reply_mentions(const struct dsx_call *c, const char *needle)
{
    char *buf = malloc(65536);
    bool found;
    if (!buf)
        return true;
    (void)json_write(&c->reply.data, buf, 65536);
    found = strstr(buf, needle) != NULL ||
            strstr(c->reply.error.message, needle) != NULL;
    free(buf);
    return found;
}

/* ── tools/ship.sh fixture entry point ──────────────────────────────────── */

static const struct {
    const char *needle;
    const char *cls;
} dsx_sh_refusals[] = {
    { "unknown target", "unknown_target" },
    { "remote target needs ZCL_SHIP_HOSTS", "remote_hosts_unset" },
    { "invalid SSH host", "invalid_host" },
    { "duplicate SSH host", "duplicate_host" },
    { "is the immutable proof server; promote deliberately",
      "proof_server_targeted" },
    { "working tree is dirty", "dirty_tree" },
    { "behind origin/main", "behind_origin" },
    { "ahead of origin/main", "ahead_origin" },
};

static void dsx_sh_class(struct dsx_sh *r)
{
    const char *refuse = strstr(r->text, "ship: REFUSE:");
    r->cls[0] = '\0';
    for (size_t i = 0;
         refuse && i < sizeof(dsx_sh_refusals) / sizeof(*dsx_sh_refusals);
         i++) {
        if (strstr(refuse, dsx_sh_refusals[i].needle)) {
            (void)snprintf(r->cls, sizeof(r->cls), "%s",
                           dsx_sh_refusals[i].cls);
            return;
        }
    }
    if (refuse)
        (void)snprintf(r->cls, sizeof(r->cls), "unclassified");
}

/* "plan was: <sha> -> targets=<t> hosts=<a b>" and the fleet table's local
 * row, whose second column is the first 16 hex of the source id. */
static void dsx_sh_plan(struct dsx_sh *r)
{
    const char *hosts = strstr(r->text, "plan was: ");
    const char *local = strstr(r->text, "\nlocal ");
    r->hosts[0] = r->source16[0] = '\0';
    hosts = hosts ? strstr(hosts, " hosts=") : NULL;
    if (hosts)
        (void)sscanf(hosts + 7, "%255[^\n]", r->hosts);
    if (strcmp(r->hosts, "none") == 0)
        r->hosts[0] = '\0';
    if (local)
        (void)sscanf(local + 7, " %16[0-9a-f]", r->source16);
}

static void dsx_sh_env(const struct dsx *fx, const char *hosts,
                       const char *proof, bool accept, char vars[][DSX_PATH],
                       const char *envp[])
{
    size_t n = 0;
    (void)snprintf(vars[n++], DSX_PATH, "PATH=%s:/usr/local/bin:/usr/bin:/bin",
                   fx->shim);
    (void)snprintf(vars[n++], DSX_PATH, "HOME=%s", fx->home);
    (void)snprintf(vars[n++], DSX_PATH, "ZCL_SCRATCH_DIR=%s", fx->scratch);
    (void)snprintf(vars[n++], DSX_PATH, "TMPDIR=%s", fx->tmp);
    (void)snprintf(vars[n++], DSX_PATH, "SHIP_HARDLINK_TOOL=%s/hardlink",
                   fx->shim);
    (void)snprintf(vars[n++], DSX_PATH, "SHIP_FIXTURE_SSH_LOG=%s", fx->ssh_log);
    (void)snprintf(vars[n++], DSX_PATH, "LANG=C");
    (void)snprintf(vars[n++], DSX_PATH, "SHIP_MAKE=true");
    (void)snprintf(vars[n++], DSX_PATH, "ZCL_SHIP_HOSTS=%s", hosts ? hosts : "");
    (void)snprintf(vars[n++], DSX_PATH, "ZCL_SHIP_PROOF_SERVER=%s",
                   proof ? proof : "");
    (void)snprintf(vars[n++], DSX_PATH, "ZCL_SHIP_ACCEPT_ONE_WAY_SCHEMA=%s",
                   accept ? "1" : "0");
    if (getenv("SHIP_TEST_NODE_UNIT"))
        (void)snprintf(vars[n++], DSX_PATH, "ZCL_SHIP_NODE_UNIT=%s",
                       getenv("SHIP_TEST_NODE_UNIT"));
    if (getenv("SHIP_FIXTURE_NODE_PID"))
        (void)snprintf(vars[n++], DSX_PATH, "SHIP_FIXTURE_NODE_PID=%s",
                       getenv("SHIP_FIXTURE_NODE_PID"));
    for (size_t i = 0; i < n; i++)
        envp[i] = vars[i];
    envp[n] = NULL;
}

/* Run the full shell entry point with only fixture environment and targets.
 * Non-dry calls can publish only to the fixture's local bare remote. */
static void dsx_ship_sh_run(struct dsx_sh *r, const struct dsx *fx,
                        const char *hosts, const char *proof, bool accept,
                        const char *arg1, const char *arg2, bool dry_run)
{
    char vars[DSX_ENV_MAX][DSX_PATH];
    const char *envp[DSX_ENV_MAX + 1];
    const char *argv[32];
    size_t n = 0;
    bool timed_out = false;
    dsx_sh_env(fx, hosts, proof, accept, vars, envp);
    argv[n++] = "env";
    argv[n++] = "-i";
    for (size_t i = 0; envp[i]; i++)
        argv[n++] = envp[i];
    argv[n++] = "bash";
    argv[n++] = "-c";
    argv[n++] = dry_run
        ? "exec 2>&1; exec bash tools/ship.sh --dry-run \"$@\""
        : "exec 2>&1; exec bash tools/ship.sh \"$@\"";
    argv[n++] = "ship-fixture";
    argv[n++] = arg1;
    argv[n++] = arg1 ? arg2 : NULL;
    argv[n] = NULL;
    r->rc = zcl_spawn_capture_in_dir_observed(argv, fx->repo, r->text,
                                              sizeof(r->text), 120000,
                                              &timed_out);
    r->rc = timed_out ? -1 : r->rc;
    dsx_sh_class(r);
    r->banked = strstr(r->text, "banked for this exact source id") != NULL;
    r->pushing_first = strstr(r->text, "pushing first") != NULL;
    r->forward_only = strstr(r->text, "local FORWARD-ONLY") != NULL;
    dsx_sh_plan(r);
}

static void dsx_ship_sh(struct dsx_sh *r, const struct dsx *fx,
                        const char *hosts, const char *proof, bool accept,
                        const char *arg1, const char *arg2)
{
    dsx_ship_sh_run(r, fx, hosts, proof, accept, arg1, arg2, true);
}

static void dsx_origin_tip(const struct dsx *fx, char out[42])
{
    const char *argv[] = { "git", "--git-dir", fx->origin, "rev-parse",
                           "refs/heads/main", NULL };
    if (dsx_run(fx->base, argv, out, 42) != 0 ||
        strlen(out) != 41 || out[40] != '\n')
        dsx_die("cannot read origin main:", fx->origin);
}

/* The id of `ref` in the fixture checkout, 40 hex. */
static void dsx_rev(const struct dsx *fx, const char *ref, char out[42])
{
    const char *argv[] = { "git", "-C", fx->repo, "rev-parse", ref, NULL };
    if (dsx_run(fx->base, argv, out, 42) != 0 ||
        strlen(out) != 41 || out[40] != '\n')
        dsx_die("cannot resolve", ref);
    out[40] = '\0';
}

/* The rollback gate as ship.sh's legs call it, build/bin/z23-ship-gate over
 * the fixture's origin/main..HEAD: "rc=<0|1|2> files=<a b>". */
static void dsx_gate_decision(const struct dsx *fx, bool accept,
                              char *out, size_t cap)
{
    char prior[42], head[42], files[DSX_PATH];
    const char *argv[] = { "build/bin/z23-ship-gate", "schema", "--repo", ".",
                           "--prior", prior, "--candidate", head,
                           "--accept-one-way", accept ? "1" : "0", NULL };
    size_t n;
    dsx_rev(fx, "origin/main", prior);
    dsx_rev(fx, "HEAD", head);
    int rc = dsx_run(fx->repo, argv, files, sizeof(files));
    n = strlen(files);
    for (size_t i = 0; i < n; i++)
        if (files[i] == '\n')
            files[i] = i + 1 < n ? ' ' : '\0';
    (void)snprintf(out, cap, "rc=%d files=%s", rc, files);
}

/* The gate CLI itself, in the fixture checkout: its exit code, its stdout in
 * `out`. `accept` is the raw ZCL_SHIP_ACCEPT_ONE_WAY_SCHEMA value; either
 * commit may be NULL to leave the option out. */
static int dsx_gate_cli(const struct dsx *fx, const char *prior,
                        const char *candidate, const char *accept, bool json,
                        char *out, size_t cap)
{
    const char *argv[16] = { "build/bin/z23-ship-gate", "schema", "--repo",
                             ".", "--prior", prior };
    size_t n = 6;
    if (candidate) {
        argv[n++] = "--candidate";
        argv[n++] = candidate;
    }
    if (accept) {
        argv[n++] = "--accept-one-way";
        argv[n++] = accept;
    }
    if (json)
        argv[n++] = "--json";
    argv[n] = NULL;
    return dsx_run(fx->repo, argv, out, cap);
}

/* The id both programs read: the fixture's own copy of the tool. */
static void dsx_capture_source_id(const struct dsx *fx, char out[96])
{
    const char *argv[] = { "tools/dev/source-identity.sh", "capture", NULL };
    if (dsx_run(fx->repo, argv, out, 96) != 0)
        out[0] = '\0';
    out[strcspn(out, "\n")] = '\0';
}

static struct dsx_sh *dsx_sh_new(void)
{
    struct dsx_sh *r = calloc(1, sizeof(*r));
    if (!r)
        dsx_die("out of memory for", "ship.sh facts");
    return r;
}

/* ── cases ──────────────────────────────────────────────────────────────── */

static int dsx_case_targets(const struct dsx *fx, struct dsx_sh *sh)
{
    int failures = 0;
    struct dsx_call c;
    TEST("ship: an unknown target is invalid input, ship.sh refuses it too") {
        dsx_hosts(DSX_HOSTS, NULL);
        dsx_ship(&c, fx, "local,staging", "d");
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(c.reply.error.code, "INVALID_INPUT");
        dsx_end(&c);
        dsx_ship_sh(sh, fx, DSX_HOSTS, NULL, false, "--targets=local,staging",
                    NULL);
        ASSERT_STR_EQ(sh->cls, "unknown_target");
        ASSERT(sh->rc != 0);
        PASS();
    }
    TEST("ship: remote with no configured hosts refuses in both") {
        dsx_hosts(NULL, NULL);
        dsx_ship(&c, fx, "remote", "d");
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(dsx_str(&c, "verdict"), "refuse");
        ASSERT_STR_EQ(dsx_class(&c), "remote_hosts_unset");
        dsx_end(&c);
        dsx_ship_sh(sh, fx, NULL, NULL, false, "--targets=remote", NULL);
        ASSERT_STR_EQ(sh->cls, "remote_hosts_unset");
        PASS();
    }
    TEST("ship: an invalid host refuses in both and is never echoed") {
        dsx_hosts("shipfix-a -oProxyCommand=evil", NULL);
        dsx_ship(&c, fx, "remote", "d");
        ASSERT_STR_EQ(dsx_class(&c), "invalid_host");
        ASSERT(!dsx_reply_mentions(&c, "ProxyCommand"));
        dsx_end(&c);
        dsx_ship_sh(sh, fx, "shipfix-a -oProxyCommand=evil", NULL, false,
                    "--targets=remote", NULL);
        ASSERT_STR_EQ(sh->cls, "invalid_host");
        PASS();
    }
    TEST("ship: a repeated host refuses in both") {
        dsx_hosts("shipfix-a shipfix-a", NULL);
        dsx_ship(&c, fx, "remote", "d");
        ASSERT_STR_EQ(dsx_class(&c), "duplicate_host");
        dsx_end(&c);
        dsx_ship_sh(sh, fx, "shipfix-a shipfix-a", NULL, false,
                    "--targets=remote", NULL);
        ASSERT_STR_EQ(sh->cls, "duplicate_host");
        PASS();
    }
_test_next:
    return failures;
}

static int dsx_case_proof_and_names(const struct dsx *fx, struct dsx_sh *sh)
{
    int failures = 0;
    struct dsx_call c;
    char names[256];
    TEST("ship: naming remote while the proof server is listed refuses") {
        dsx_hosts(DSX_HOSTS, DSX_PROOF);
        dsx_ship(&c, fx, "remote", "d");
        ASSERT_STR_EQ(dsx_class(&c), "proof_server_targeted");
        dsx_end(&c);
        dsx_ship_sh(sh, fx, DSX_HOSTS, DSX_PROOF, false, "--targets=remote",
                    NULL);
        ASSERT_STR_EQ(sh->cls, "proof_server_targeted");
        PASS();
    }
    TEST("ship: ZCL_SHIP_ALLOW_PROOF_SERVER=1 admits the proof server") {
        dsx_hosts(DSX_HOSTS, DSX_PROOF);
        (void)setenv("ZCL_SHIP_ALLOW_PROOF_SERVER", "1", 1);
        dsx_ship(&c, fx, "remote", "d");
        ASSERT_STR_EQ(dsx_str(&c, "verdict"), "ready");
        dsx_host_names(&c, names, sizeof(names));
        ASSERT_STR_EQ(names, DSX_HOSTS);
        ASSERT(dsx_bool(&c, "proof_server_promoted"));
        dsx_end(&c);
        PASS();
    }
    TEST("ship: an address-shaped destination is reported by position only") {
        dsx_hosts("shipfix-a ops@10.9.8.7 node.example.net", NULL);
        dsx_ship(&c, fx, "remote", "d");
        ASSERT_STR_EQ(dsx_str(&c, "verdict"), "ready");
        dsx_host_names(&c, names, sizeof(names));
        ASSERT_STR_EQ(names, "shipfix-a target-2 target-3");
        ASSERT(dsx_host_redacted(&c, 1));
        ASSERT(!dsx_host_redacted(&c, 0));
        ASSERT(!dsx_reply_mentions(&c, "10.9.8.7"));
        ASSERT(!dsx_reply_mentions(&c, "example.net"));
        dsx_end(&c);
        PASS();
    }
_test_next:
    return failures;
}

static int dsx_case_ready(const struct dsx *fx, struct dsx_sh *sh,
                          char source_id[96])
{
    int failures = 0;
    struct dsx_call c;
    char names[256];
    TEST("ship: a clean current checkout plans ready, matching ship.sh") {
        dsx_capture_source_id(fx, source_id);
        ASSERT(strlen(source_id) == 64);
        dsx_hosts(DSX_HOSTS, DSX_PROOF);
        dsx_ship(&c, fx, NULL, "d");
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(dsx_str(&c, "verdict"), "ready");
        ASSERT_STR_EQ(dsx_str(&c, "source_id"), source_id);
        ASSERT_STR_EQ(dsx_str(&c, "proof_server_skipped"), DSX_PROOF);
        ASSERT(!dsx_bool(&c, "gate.stamp_present"));
        ASSERT(!dsx_bool(&c, "gate.banked"));
        ASSERT_STR_EQ(dsx_str(&c, "schema_one_way.verdict"), "none");
        ASSERT_EQ(dsx_int(&c, "schema_one_way.decision_rc"), 0);
        ASSERT_EQ(dsx_int(&c, "checkout.ahead"), 0);
        dsx_host_names(&c, names, sizeof(names));
        dsx_end(&c);
        dsx_ship_sh(sh, fx, DSX_HOSTS, DSX_PROOF, false, NULL, NULL);
        if (sh->rc != 0)
            fprintf(stderr, "ready plan rc=%d output:\n%s\n", sh->rc, sh->text);
        ASSERT_EQ(sh->rc, 0);
        ASSERT_STR_EQ(sh->cls, "");
        ASSERT_STR_EQ(sh->hosts, names);
        ASSERT_STR_EQ(names, "shipfix-a shipfix-b");
        ASSERT(strstr(sh->text, "skipping " DSX_PROOF) != NULL);
        ASSERT(!sh->banked);
        ASSERT_EQ(strncmp(sh->source16, source_id, 16), 0);
        PASS();
    }
    TEST("ship: without dry_run a ready plan is BLOCKED, never a deploy") {
        dsx_ship(&c, fx, "local", "");
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_BLOCKED);
        ASSERT_STR_EQ(c.reply.error.code, "SHIP_DEPLOY_NOT_PORTED");
        dsx_end(&c);
        PASS();
    }
_test_next:
    return failures;
}

static int dsx_case_gate(const struct dsx *fx, struct dsx_sh *sh,
                         const char *source_id)
{
    int failures = 0;
    struct dsx_call c;
    char stamp[DSX_PATH + 128];
    TEST("ship: the gate is banked only under skip_gate with a stamp") {
        (void)snprintf(stamp, sizeof(stamp), "%s/.cache/zcl-ship/%s.passed",
                       fx->home, source_id);
        dsx_write(stamp, "2026-10-09T01:02:03Z\n", 0644);
        dsx_hosts(DSX_HOSTS, DSX_PROOF);
        dsx_ship(&c, fx, "local", "d");
        ASSERT(dsx_bool(&c, "gate.stamp_present"));
        ASSERT(!dsx_bool(&c, "gate.banked"));
        ASSERT_STR_EQ(dsx_str(&c, "gate.action"), "run_lint_and_full_suite");
        dsx_end(&c);
        dsx_ship_sh(sh, fx, DSX_HOSTS, DSX_PROOF, false, "--targets=local",
                    NULL);
        ASSERT(!sh->banked);
        dsx_ship(&c, fx, "local", "ds");
        ASSERT(dsx_bool(&c, "gate.banked"));
        ASSERT_STR_EQ(dsx_str(&c, "gate.stamp_at"), "2026-10-09T01:02:03Z");
        ASSERT_STR_EQ(dsx_str(&c, "gate.action"), "reuse_banked");
        dsx_end(&c);
        dsx_ship_sh(sh, fx, DSX_HOSTS, DSX_PROOF, false, "--targets=local",
                    "--skip-gate");
        ASSERT_EQ(sh->rc, 0);
        ASSERT(sh->banked);
        PASS();
    }
_test_next:
    return failures;
}

static int dsx_case_dirty_behind(const struct dsx *fx, struct dsx_sh *sh)
{
    int failures = 0;
    struct dsx_call c;
    char path[DSX_PATH + 32];
    TEST("ship: a dirty tree refuses in both, and fails without dry_run") {
        (void)snprintf(path, sizeof(path), "%s/stray.txt", fx->repo);
        dsx_write(path, "uncommitted\n", 0644);
        dsx_hosts(DSX_HOSTS, DSX_PROOF);
        dsx_ship(&c, fx, NULL, "d");
        ASSERT_STR_EQ(dsx_class(&c), "dirty_tree");
        dsx_end(&c);
        dsx_ship(&c, fx, NULL, "");
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(c.reply.error.code, "SHIP_REFUSED");
        ASSERT_STR_EQ(c.reply.error.evidence, "refusal.class=dirty_tree");
        dsx_end(&c);
        dsx_ship_sh(sh, fx, DSX_HOSTS, DSX_PROOF, false, NULL, NULL);
        ASSERT_STR_EQ(sh->cls, "dirty_tree");
        ASSERT_EQ(remove(path), 0);
        PASS();
    }
    TEST("ship: HEAD behind origin/main refuses in both") {
        (void)snprintf(path, sizeof(path), "%s/README", fx->repo);
        dsx_write(path, "ship fixture v2\n", 0644);
        dsx_commit(fx, "advance origin");
        dsx_git(fx, (const char *const[]){ "push", "-q", "origin",
                                           "HEAD:main", NULL });
        dsx_git(fx, (const char *const[]){ "reset", "-q", "--hard", "HEAD~1",
                                           NULL });
        dsx_ship(&c, fx, NULL, "d");
        ASSERT_STR_EQ(dsx_class(&c), "behind_origin");
        ASSERT_EQ(dsx_int(&c, "checkout.behind"), 1);
        dsx_end(&c);
        dsx_ship_sh(sh, fx, DSX_HOSTS, DSX_PROOF, false, NULL, NULL);
        ASSERT_STR_EQ(sh->cls, "behind_origin");
        dsx_git(fx, (const char *const[]){ "reset", "-q", "--hard",
                                           "origin/main", NULL });
        PASS();
    }
_test_next:
    return failures;
}

/* The fixture is its own repository whatever git environment it inherits.
 * A GIT_DIR exported by a hook (or any launcher) would otherwise make its
 * `git init` a no-op on that repository, and a config write after it would
 * land in that repository's shared .git/config. */
static int dsx_case_fixture_env(void)
{
    int failures = 0;
    struct dsx fx;
    char victim[DSX_PATH + 32], out[256];
    TEST("ship: the fixture is its own repository whatever git environment it inherits") {
        dsx_paths(&fx);
        (void)snprintf(victim, sizeof(victim), "%s/inherited.git", fx.base);
        (void)setenv("GIT_DIR", victim, 1);
        (void)setenv("GIT_WORK_TREE", fx.base, 1);
        dsx_fixture(&fx);
        ASSERT(getenv("GIT_DIR") == NULL);
        ASSERT(getenv("GIT_WORK_TREE") == NULL);
        /* Nothing of the fixture landed at the inherited GIT_DIR. */
        ASSERT(access(victim, F_OK) != 0);
        /* Its own repository, holding no identity: commits carry theirs. */
        ASSERT(dsx_run(fx.repo, (const char *const[]){ "git", "config", "--get",
                                                        "user.email", NULL },
                       out, sizeof(out)) != 0);
        ASSERT_STR_EQ(out, "");
        PASS();
    }

_test_next:
    return failures;
}

static int dsx_case_ahead(const struct dsx *fx, struct dsx_sh *sh)
{
    int failures = 0;
    struct dsx_call c;
    char path[DSX_PATH + 64], files[256], decision[512];
    TEST("ship: native ahead checkout refuses publication") {
        (void)snprintf(path, sizeof(path), "%s/README", fx->repo);
        dsx_write(path, "ship fixture v3\n", 0644);
        dsx_commit(fx, "unpushed readme");
        dsx_ship(&c, fx, "local", "d");
        ASSERT_STR_EQ(dsx_class(&c), "ahead_origin");
        ASSERT_STR_EQ(dsx_str(&c, "schema_one_way.verdict"), "none");
        dsx_end(&c);
        PASS();
    }
    TEST("ship: non-dry ahead refusal preserves the exact remote main tip") {
        char before[42], after[42];
        dsx_origin_tip(fx, before);
        dsx_ship_sh_run(sh, fx, NULL, NULL, false, "--targets=local",
                        NULL, false);
        dsx_origin_tip(fx, after);
        ASSERT_STR_EQ(after, before);
        ASSERT_EQ(sh->rc, 1);
        ASSERT_STR_EQ(sh->cls, "ahead_origin");
        ASSERT(!sh->pushing_first);
        PASS();
    }
    TEST("ship: skip-gate cannot publish an ahead checkout") {
        char before[42], after[42];
        dsx_origin_tip(fx, before);
        dsx_ship_sh_run(sh, fx, NULL, NULL, false, "--targets=local",
                        "--skip-gate", false);
        dsx_origin_tip(fx, after);
        ASSERT_STR_EQ(after, before);
        ASSERT_EQ(sh->rc, 1);
        ASSERT_STR_EQ(sh->cls, "ahead_origin");
        ASSERT(!sh->pushing_first);
        PASS();
    }
    TEST("ship: dry-run ahead checkout refuses publication") {
        dsx_ship_sh(sh, fx, DSX_HOSTS, DSX_PROOF, false, "--targets=local",
                    NULL);
        ASSERT_EQ(sh->rc, 1);
        ASSERT_STR_EQ(sh->cls, "ahead_origin");
        ASSERT(!sh->pushing_first);
        ASSERT(!sh->forward_only);
        PASS();
    }
    TEST("ship: a schema-file edit with no DDL or version change is not a schema change") {
        (void)snprintf(path, sizeof(path), "%s/" DSX_SCHEMA_FILE, fx->repo);
        dsx_write(path, DSX_DDL "int benign;\n", 0644);
        dsx_commit(fx, "unpushed benign schema-file edit");
        dsx_gate_decision(fx, true, decision, sizeof(decision));
        ASSERT_STR_EQ(decision, "rc=0 files=");
        dsx_planner_files(fx, files, sizeof(files));
        ASSERT_STR_EQ(files, "");
        PASS();
    }
    TEST("ship: a trigger-only migration is a schema change the gate must catch") {
        (void)snprintf(path, sizeof(path), "%s/" DSX_SCHEMA_FILE, fx->repo);
        dsx_write(path,
                   "int fixture_schema;\n"
                   "CREATE TRIGGER fixture_trg AFTER INSERT ON fixture "
                   "BEGIN SELECT 1; END;\n",
                   0644);
        dsx_commit(fx, "unpushed trigger migration");
        dsx_gate_decision(fx, false, decision, sizeof(decision));
        ASSERT_STR_EQ(decision, "rc=1 files=" DSX_SCHEMA_FILE);
        /* The planner applies the same rule; its own filter once missed
         * triggers and views, and called such a candidate ready. */
        dsx_ship(&c, fx, "local", "d");
        ASSERT_STR_EQ(dsx_str(&c, "schema_one_way.verdict"), "would_refuse");
        dsx_schema_files(&c, files, sizeof(files));
        ASSERT_STR_EQ(files, DSX_SCHEMA_FILE);
        dsx_end(&c);
        PASS();
    }
    TEST("ship: a view migration is a schema change the gate must catch") {
        (void)snprintf(path, sizeof(path), "%s/" DSX_SCHEMA_FILE, fx->repo);
        dsx_write(path,
                   "int fixture_schema;\n"
                   "CREATE VIEW fixture_vw AS SELECT a FROM fixture;\n",
                   0644);
        dsx_commit(fx, "unpushed view migration");
        dsx_gate_decision(fx, false, decision, sizeof(decision));
        ASSERT_STR_EQ(decision, "rc=1 files=" DSX_SCHEMA_FILE);
        dsx_ship(&c, fx, "local", "d");
        ASSERT_STR_EQ(dsx_str(&c, "schema_one_way.verdict"), "would_refuse");
        dsx_schema_files(&c, files, sizeof(files));
        ASSERT_STR_EQ(files, DSX_SCHEMA_FILE);
        dsx_end(&c);
        PASS();
    }
    TEST("ship: DDL mentioned only inside an added comment is not a schema change") {
        (void)snprintf(path, sizeof(path), "%s/" DSX_SCHEMA_FILE, fx->repo);
        dsx_write(path,
                   "int fixture_schema;\n"
                   "/* a note: do not write CREATE TABLE or ALTER TABLE "
                   "here without bumping the schema */\n",
                   0644);
        dsx_commit(fx, "unpushed comment-only mention");
        dsx_gate_decision(fx, false, decision, sizeof(decision));
        ASSERT_STR_EQ(decision, "rc=0 files=");
        PASS();
    }
    TEST("ship: DDL after a leading block comment on a code line is still a schema change") {
        (void)snprintf(path, sizeof(path), "%s/" DSX_SCHEMA_FILE, fx->repo);
        dsx_write(path,
                   "int fixture_schema;\n"
                   "/* v68 */ ALTER TABLE fixture ADD c;\n",
                   0644);
        dsx_commit(fx, "unpushed commented alter");
        dsx_gate_decision(fx, false, decision, sizeof(decision));
        ASSERT_STR_EQ(decision, "rc=1 files=" DSX_SCHEMA_FILE);
        PASS();
    }
    TEST("ship: a TEMP trigger is a schema change the gate must catch") {
        (void)snprintf(path, sizeof(path), "%s/" DSX_SCHEMA_FILE, fx->repo);
        dsx_write(path,
                   "int fixture_schema;\n"
                   "CREATE TEMP TRIGGER fixture_ttrg AFTER INSERT ON fixture "
                   "BEGIN SELECT 1; END;\n",
                   0644);
        dsx_commit(fx, "unpushed temp trigger migration");
        dsx_gate_decision(fx, false, decision, sizeof(decision));
        ASSERT_STR_EQ(decision, "rc=1 files=" DSX_SCHEMA_FILE);
        PASS();
    }
    TEST("ship: a schema change is would_refuse, rc 1, as ship.sh decides") {
        (void)snprintf(path, sizeof(path), "%s/" DSX_SCHEMA_FILE, fx->repo);
        dsx_write(path, "int fixture_schema;\nALTER TABLE fixture ADD b;\n", 0644);
        dsx_commit(fx, "unpushed schema change");
        dsx_ship(&c, fx, "local", "d");
        ASSERT_STR_EQ(dsx_class(&c), "ahead_origin");
        ASSERT_STR_EQ(dsx_str(&c, "schema_one_way.verdict"), "would_refuse");
        ASSERT_EQ(dsx_int(&c, "schema_one_way.decision_rc"), 1);
        dsx_schema_files(&c, files, sizeof(files));
        ASSERT_STR_EQ(files, DSX_SCHEMA_FILE);
        dsx_end(&c);
        dsx_gate_decision(fx, false, decision, sizeof(decision));
        ASSERT_STR_EQ(decision, "rc=1 files=" DSX_SCHEMA_FILE);
        dsx_ship_sh(sh, fx, DSX_HOSTS, DSX_PROOF, false, "--targets=local",
                    NULL);
        ASSERT(!sh->forward_only);
        PASS();
    }
    TEST("ship: accepted one-way schema still refuses an ahead checkout") {
        dsx_ship(&c, fx, "local", "da");
        ASSERT_STR_EQ(dsx_str(&c, "schema_one_way.verdict"),
                      "forward_only_accepted");
        ASSERT_EQ(dsx_int(&c, "schema_one_way.decision_rc"), 2);
        dsx_end(&c);
        dsx_gate_decision(fx, true, decision, sizeof(decision));
        ASSERT_STR_EQ(decision, "rc=2 files=" DSX_SCHEMA_FILE);
        dsx_ship_sh(sh, fx, DSX_HOSTS, DSX_PROOF, true, "--targets=local",
                    NULL);
        ASSERT_EQ(sh->rc, 1);
        ASSERT_STR_EQ(sh->cls, "ahead_origin");
        ASSERT(!sh->forward_only);
        PASS();
    }
    TEST("ship: a NODE_DB_SCHEMA_LATEST bump alone lists database.h") {
        dsx_git(fx, (const char *const[]){ "reset", "-q", "--hard",
                                           "origin/main", NULL });
        (void)snprintf(path, sizeof(path), "%s/" DSX_SCHEMA_HEADER, fx->repo);
        dsx_write(path, "#define NODE_DB_SCHEMA_LATEST 88\n", 0644);
        dsx_commit(fx, "unpushed version bump");
        dsx_gate_decision(fx, false, decision, sizeof(decision));
        ASSERT_STR_EQ(decision, "rc=1 files=" DSX_SCHEMA_HEADER);
        dsx_planner_files(fx, files, sizeof(files));
        ASSERT_STR_EQ(files, DSX_SCHEMA_HEADER);
        PASS();
    }
    TEST("ship: removing a DDL line alone is not a schema change") {
        dsx_git(fx, (const char *const[]){ "reset", "-q", "--hard",
                                           "origin/main", NULL });
        (void)snprintf(path, sizeof(path), "%s/" DSX_SCHEMA_FILE, fx->repo);
        dsx_write(path, "int v;\n", 0644);
        dsx_commit(fx, "unpushed DDL removal");
        dsx_gate_decision(fx, true, decision, sizeof(decision));
        ASSERT_STR_EQ(decision, "rc=0 files=");
        dsx_planner_files(fx, files, sizeof(files));
        ASSERT_STR_EQ(files, "");
        PASS();
    }
    TEST("ship: the gate names what it could not decide, and reads acceptance as ship.sh did") {
        char prior[42], head[42], bogus[41], out[512];
        (void)snprintf(path, sizeof(path), "%s/" DSX_SCHEMA_FILE, fx->repo);
        dsx_write(path, "int v;\nALTER TABLE fixture ADD c;\n", 0644);
        dsx_commit(fx, "unpushed schema change for the gate");
        dsx_rev(fx, "origin/main", prior);
        dsx_rev(fx, "HEAD", head);
        ASSERT_EQ(dsx_gate_cli(fx, prior, prior, "0", false, out, sizeof(out)), 0);
        ASSERT_STR_EQ(out, "");
        /* Any value but exactly 1 refuses, as ship.sh's own test always did. */
        ASSERT_EQ(dsx_gate_cli(fx, prior, head, "yes", false, out, sizeof(out)), 1);
        ASSERT_STR_EQ(out, DSX_SCHEMA_FILE "\n");
        ASSERT_EQ(dsx_gate_cli(fx, prior, head, "1", false, out, sizeof(out)), 2);
        ASSERT_EQ(dsx_gate_cli(fx, prior, head, "1", true, out, sizeof(out)), 2);
        ASSERT(strstr(out, "\"verdict\":\"forward_only\",\"exit\":2,\"count\":1") != NULL);
        ASSERT(strstr(out, "\"" DSX_SCHEMA_FILE "\"") != NULL);
        /* 3, 4 and 5 are the refusals ship.sh words in its own way; 64 is
         * usage. A candidate must be an exact commit too. */
        ASSERT_EQ(dsx_gate_cli(fx, "origin/main", head, "0", false, out, sizeof(out)), 3);
        (void)memset(bogus, '0', 40);
        bogus[40] = '\0';
        ASSERT_EQ(dsx_gate_cli(fx, bogus, head, "0", false, out, sizeof(out)), 4);
        ASSERT_EQ(dsx_gate_cli(fx, prior, "HEAD", "0", false, out, sizeof(out)), 5);
        ASSERT_EQ(dsx_gate_cli(fx, prior, "no-such-ref", "0", false, out, sizeof(out)), 5);
        ASSERT_EQ(dsx_gate_cli(fx, prior, NULL, "0", false, out, sizeof(out)), 64);
        PASS();
    }
    TEST("ship: a git diff that fails leaves nothing to decide from") {
        char path_env[DSX_PATH + 96], dir[DSX_PATH + 64], prior[42], head[42];
        char out[512], verdict[64] = "", listed[256] = "";
        char cls[64] = "", msg[320] = "", accepted[64] = "", cls_accepted[64] = "";
        const char *saved = getenv("PATH");
        char *path_saved = saved ? strdup(saved) : NULL;
        struct dsx_call c;
        int rc;
        /* The plan a real run makes: a landed schema change, its parent
         * named as the rollback commit, so the diff is the only thing
         * between the plan and a decision. */
        dsx_rev(fx, "origin/main", prior);
        dsx_git(fx, (const char *const[]){ "push", "-q", "origin", "HEAD:main", NULL });
        dsx_rev(fx, "HEAD", head);
        ASSERT(strcmp(prior, head) != 0);
        /* A git ahead of the real one on PATH that fails every diff. */
        (void)snprintf(dir, sizeof(dir), "%s/gitshim", fx->base);
        (void)snprintf(path, sizeof(path), "%s/git", dir);
        dsx_write(path,
                  "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = diff ] && exit 128; done\n"
                  "exec /usr/bin/git \"$@\"\n", 0755);
        (void)snprintf(path_env, sizeof(path_env), "%s:/usr/bin:/bin", dir);
        (void)setenv("PATH", path_env, 1);
        rc = dsx_gate_cli(fx, prior, head, "0", false, out, sizeof(out));
        dsx_ship_with_rollback(&c, fx, "local", "d", prior);
        if (dsx_str(&c, "schema_one_way.verdict"))
            (void)snprintf(verdict, sizeof(verdict), "%s", dsx_str(&c, "schema_one_way.verdict"));
        (void)snprintf(cls, sizeof(cls), "%s", dsx_class(&c));
        if (dsx_str(&c, "refusal.message"))
            (void)snprintf(msg, sizeof(msg), "%s", dsx_str(&c, "refusal.message"));
        dsx_schema_files(&c, listed, sizeof(listed));
        dsx_end(&c);
        /* Under acceptance too, still with the failing git ahead on PATH. */
        dsx_ship_with_rollback(&c, fx, "local", "da", prior);
        (void)snprintf(accepted, sizeof(accepted), "%s", dsx_str(&c, "schema_one_way.verdict"));
        (void)snprintf(cls_accepted, sizeof(cls_accepted), "%s", dsx_class(&c));
        dsx_end(&c);
        if (path_saved)
            (void)setenv("PATH", path_saved, 1);
        else
            (void)unsetenv("PATH");
        free(path_saved);
        ASSERT_EQ(rc, 5);
        ASSERT_STR_EQ(out, "");
        /* The planner has no gate to defer to. It answers as the legs do on
         * the gate's 5: it refuses, whatever the acceptance, rather than
         * allege a difference it never saw or accept one; the header it
         * names is what it would have had to assume, not a decision. */
        ASSERT_STR_EQ(cls, "schema_one_way");
        ASSERT(strstr(msg, "cannot compare persistent-schema code") != NULL);
        ASSERT_STR_EQ(verdict, "unknown");
        ASSERT_STR_EQ(listed, DSX_SCHEMA_HEADER);
        ASSERT_STR_EQ(cls_accepted, "schema_one_way");
        ASSERT_STR_EQ(accepted, "unknown");
        PASS();
    }
_test_next:
    return failures;
}

/* The one rule both ship.sh's gate and the planner apply, on literals: the
 * line filter over every comment and DDL shape the shell filter read (its
 * verdicts here are the shell's, proven line for line before the port), the
 * version line, the file list, the diff scan and the verdict. Then ship.sh
 * itself: both legs hand the gate the decision, once each, and nothing in it
 * guesses a commit id or a diff on its own. */
static int dsx_case_rule(void)
{
    int failures = 0;
    char out[24], files[256];
    char *text;
    size_t calls;
    static const char *const gate_call =
        "ship_schema_gate \"$REPO_ROOT\" \"$prior_commit\" \"$HEAD_SHA\"";
    static const struct {
        const char *line;
        bool ddl;
    } lines[] = {
        { "CREATE TABLE t(a);", true },
        { "  create unique index ix on t(a);", true },
        { "create view v as select 1;", true },
        { "CREATE TEMP TRIGGER tr AFTER INSERT ON t BEGIN SELECT 1; END;", true },
        { "create temporary view v as select 1;", true },
        { "create or replace view v as select 1;", true },
        { "CREATE OR REPLACE TRIGGER tr BEGIN SELECT 1; END;", true },
        { "create materialized view mv as select 1;", true },
        { "create or replace materialized view mv as select 1;", true },
        { "create virtual table ft using fts5(a);", true },
        { "ALTER TABLE t ADD COLUMN b;", true },
        { "drop table t;", true },
        { "DROP INDEX ix;", true },
        { "drop view v;", true },
        { "Drop Trigger tr;", true },
        { "PRAGMA user_version = 93;", true },
        { "Create Unique Table", true },
        { "/* alter table t add column b */", false },
        { "   /* create table x(y);", false },
        { "/* x **", false },
        { "/*x*/", false },
        { "/*/", false },
        { "/**/", false },
        { "/* a * b */ drop table t;", true },
        { " * create table x(y);", false },
        { "*drop table t;", false },
        { "*", false },
        { "// drop table t;", false },
        { "   // create table", false },
        { "*/ drop table t;", true },
        { "/* v68 */ ALTER TABLE t ADD COLUMN b;", true },
        { "int x; /* drop table t; */", true },
        { "/* drop table t; */", false },
        { "/* drop table t; */ x", true },
        { "/* drop table */ /* create table */", true },
        { "	/*create table*/", false },
        { "", false },
        { "", false },
        { "create  table t;", false },
        { "createtable", false },
        { "create tablex", true },
        { "recreate table t;", true },
        { "create UNIQUE index", true },
        { "create temp  view", false },
        { "Create Virtual Table", true },
        { "alter  table", false },
        { "user_version", true },
        { "USER_VERSION", true },
        { "user version", false },
        { "create materialized  view", false },
        { "create or replace  view", false },
        { "create OR REPLACE View", true },
        { "drop  table", false },
        { "/* unclosed with stars **", false },
        { "/* drop table t; **", true },
        { "/* drop table t; */x", true },
        { "  /* drop table t; */", false },
        { "/*drop table*/drop index", true },
        { "//", false },
        { "/", false },
        { "* /", false },
        { "*/", false },
        { " * / drop table t;", false },
        { "x /* drop table */", true },
        { "+create table t;", true },
        { "   SELECT 'create table' FROM t;", true },
        { "\"CREATE TABLE\" in a string", true },
        { "static const char *q = \"/* drop table */\";", true },
        { "#define X drop table", true },
    };
    TEST("ship: the DDL filter reads every line as the shell filter did") {
        for (size_t i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
            if (zcl_ship_schema_line_is_ddl(lines[i].line) != lines[i].ddl) {
                fprintf(stderr, "dev_ship: line %zu <%s>: ddl=%d, want %d\n",
                        i, lines[i].line,
                        zcl_ship_schema_line_is_ddl(lines[i].line),
                        lines[i].ddl);
                ASSERT(false);
            }
        }
        ASSERT(!zcl_ship_schema_line_is_ddl(NULL));
        PASS();
    }
    TEST("ship: the version is the first NODE_DB_SCHEMA_LATEST define") {
        ASSERT(zcl_ship_schema_version("#define NODE_DB_SCHEMA_LATEST 93\n", out));
        ASSERT_STR_EQ(out, "93");
        ASSERT(zcl_ship_schema_version(
            "  #  define   NODE_DB_SCHEMA_LATEST\t42 /* c */\n", out));
        ASSERT_STR_EQ(out, "42");
        ASSERT(zcl_ship_schema_version("#define NODE_DB_SCHEMA_LATEST 93\n"
                                       "#define NODE_DB_SCHEMA_LATEST 94\n",
                                       out));
        ASSERT_STR_EQ(out, "93");
        ASSERT(!zcl_ship_schema_version("#define NODE_DB_SCHEMA_LATEST_FOO 93\n", out));
        ASSERT(!zcl_ship_schema_version("#define NODE_DB_SCHEMA_LATEST93\n", out));
        ASSERT(!zcl_ship_schema_version("#defineNODE_DB_SCHEMA_LATEST 93\n", out));
        ASSERT(!zcl_ship_schema_version("#define NODE_DB_SCHEMA_LATEST \n", out));
        ASSERT(!zcl_ship_schema_version("// #define NODE_DB_SCHEMA_LATEST 93\n", out));
        ASSERT(!zcl_ship_schema_version("", out));
        ASSERT(!zcl_ship_schema_version(NULL, out));
        PASS();
    }
    TEST("ship: the file list is sorted, unique and bounded by its buffer") {
        files[0] = '\0';
        zcl_ship_schema_list_add(files, sizeof(files), "b.c");
        zcl_ship_schema_list_add(files, sizeof(files), "a.c");
        zcl_ship_schema_list_add(files, sizeof(files), "a.c");
        zcl_ship_schema_list_add(files, sizeof(files), "c.c");
        ASSERT_STR_EQ(files, "a.c\nb.c\nc.c\n");
        (void)snprintf(files, sizeof(files), "b.c\n");
        zcl_ship_schema_list_add(files, 8, "a.c");
        ASSERT_STR_EQ(files, "b.c\n");
        zcl_ship_schema_list_add(files, 10, "a.c");
        ASSERT_STR_EQ(files, "a.c\nb.c\n");
        PASS();
    }
    TEST("ship: the diff scan lists each file gaining DDL, once") {
        static const char diff[] =
            "diff --git a/x.c b/x.c\n--- a/x.c\n+++ b/x.c\n@@ -1 +1 @@\n"
            "-int v;\n+CREATE TABLE t(a);\n-drop table t;\n"
            "diff --git a/y.c b/y.c\n+++ b/y.c\n@@ -1 +1,2 @@\n"
            "-create table old(a);\n+/* drop table */\n+// create table q\n"
            "diff --git a/z.c b/z.c\n+++ /dev/null\n@@ -1 +0,0 @@\n-z\n"
            "diff --git a/w.c b/w.c\n+++ b/w.c\n@@ -0,0 +1,2 @@\n"
            "-drop view v;\n+create virtual table ft using fts5(a);\n";
        files[0] = '\0';
        zcl_ship_schema_scan_diff(diff, files, sizeof(files));
        ASSERT_STR_EQ(files, "w.c\nx.c\n");
        files[0] = '\0';
        zcl_ship_schema_scan_diff("", files, sizeof(files));
        ASSERT_STR_EQ(files, "");
        PASS();
    }
    TEST("ship: the verdict follows the changed count and the acceptance") {
        ASSERT(zcl_ship_schema_decide(0, false) == ZCL_SHIP_SCHEMA_NONE);
        ASSERT(zcl_ship_schema_decide(0, true) == ZCL_SHIP_SCHEMA_NONE);
        ASSERT(zcl_ship_schema_decide(2, false) == ZCL_SHIP_SCHEMA_REFUSE);
        ASSERT(zcl_ship_schema_decide(2, true) == ZCL_SHIP_SCHEMA_ACCEPT);
        PASS();
    }
    TEST("ship: a version that moved, or cannot be read on either side, is a change") {
        static const char v87[] = "#define NODE_DB_SCHEMA_LATEST 87\n";
        static const char v88[] = "#define NODE_DB_SCHEMA_LATEST 88\n";
        ASSERT(!zcl_ship_schema_version_moved(v87, v87));
        ASSERT(zcl_ship_schema_version_moved(v87, v88));
        ASSERT(zcl_ship_schema_version_moved(v87, ""));
        ASSERT(zcl_ship_schema_version_moved("", v87));
        ASSERT(zcl_ship_schema_version_moved("", ""));
        ASSERT(zcl_ship_schema_version_moved(v87, NULL));
        ASSERT(zcl_ship_schema_version_moved(NULL, NULL));
        PASS();
    }
    TEST("ship: ship.sh hands both legs to the gate and guesses nothing itself") {
        text = dsx_slurp("tools/ship.sh");
        calls = 0;
        for (const char *p = text; (p = strstr(p, gate_call)) != NULL; p++)
            calls++;
        ASSERT_EQ(calls, 2);
        ASSERT(strstr(text, "    $SHIP_MAKE z23-ship-gate >&2 || return 5") != NULL);
        ASSERT(strstr(text, "ship_schema_files_changed") == NULL);
        ASSERT(strstr(text, "ship_one_way_schema_decision") == NULL);
        ASSERT(strstr(text, "cat-file -e \"$prior_commit") == NULL);
        free(text);
        PASS();
    }
_test_next:
    return failures;
}
/* The ssh stand-in saw only the two fixture aliases ship.sh deploys to. */
static bool dsx_ssh_only_fixture_hosts(const struct dsx *fx)
{
    FILE *fp = fopen(fx->ssh_log, "r");
    char line[1024];
    bool ok = fp != NULL;
    while (ok && fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "-o ", 3) != 0)
            continue;
        ok = strstr(line, " shipfix-a ") || strstr(line, " shipfix-b ") ||
             strstr(line, " shipfix-a\n") || strstr(line, " shipfix-b\n");
    }
    if (fp)
        (void)fclose(fp);
    return ok;
}

static int dsx_case_containment(const struct dsx *fx)
{
    int failures = 0;
    TEST("ship: ship.sh's dry runs asked ssh only about fixture aliases") {
        ASSERT(dsx_ssh_only_fixture_hosts(fx));
        PASS();
    }
_test_next:
    return failures;
}

/* Exercise the real shared guard twice, while verifying its final deploy
 * caller remains wired to a fresh invocation. All SSH stays in the shim. */
static int dsx_schema_recheck(const struct dsx *fx, const char *old, char *out, size_t cap)
{
    static const char script[] =
        "exec 2>&1; set -eo pipefail; REPO_ROOT=$PWD; HEAD_SHA=$(git rev-parse HEAD); "
        "REMOTE_NODE_UNIT=zclassic23.service; SSH_OPTS=(); "
        "die() { printf 'REFUSE: %s\\n' \"$*\" >&2; exit 1; }; say() { :; }; "
        "eval \"$(sed -n '/^ship_schema_refuse() {/,/^}/p; /^ship_schema_gate() {/,/^}/p; /^ship_remote_schema_check() {/,/^}/p' tools/ship.sh)\"; "
        "sed -n '/^deploy_remote() {/,/^}/p' tools/ship.sh | grep -F 'ship_remote_schema_check \"$host\"' >/dev/null; "
        "ship_remote_schema_check shipfix-a; printf 'early-ok\\n'; "
        "printf '%s' \"$1\" > \"$HOME/ship-prior\"; ship_remote_schema_check shipfix-a; printf 'final-incorrectly-accepted\\n'";
    char vars[DSX_ENV_MAX][DSX_PATH];
    const char *envp[DSX_ENV_MAX + 1], *argv[24];
    size_t n = 0;
    dsx_sh_env(fx, "shipfix-a", NULL, false, vars, envp);
    argv[n++] = "env"; argv[n++] = "-i";
    for (size_t i = 0; envp[i]; i++) argv[n++] = envp[i];
    argv[n++] = "bash"; argv[n++] = "-c"; argv[n++] = script;
    argv[n++] = "ship-schema-recheck"; argv[n++] = old; argv[n] = NULL;
    return dsx_run(fx->repo, argv, out, cap);
}

/* A real non-dry ship must refuse a known schema change before fake Make
 * reaches lint/build; the private fixture remote has no service or node. */
static int dsx_case_remote_schema_preflight(struct dsx_sh *sh)
{
    int failures = 0;
    struct dsx fx = {0};
    char prior[42], head[42], path[DSX_PATH + 64];
    dsx_paths(&fx);
    dsx_fixture(&fx);
    dsx_origin_tip(&fx, prior);
    (void)snprintf(path, sizeof(path), "%s/" DSX_SCHEMA_HEADER, fx.repo);
    dsx_write(path, "#define NODE_DB_SCHEMA_LATEST 88\n", 0644);
    dsx_commit(&fx, "schema version bump");
    dsx_git(&fx, (const char *const[]){"push", "-q", "origin", "HEAD:main", NULL});
    dsx_origin_tip(&fx, head);
    (void)snprintf(path, sizeof(path), "%s/ship-prior", fx.home);
    dsx_write(path, prior, 0600);
    TEST("ship: remote schema refusal precedes lint and build") {
        dsx_ship_sh_run(sh, &fx, "shipfix-a", NULL, false, "--targets=remote", NULL, false);
        if (!strstr(sh->text, "candidate changes persistent-schema code; automatic binary rollback is not safe"))
            fprintf(stderr, "schema preflight rc=%d output:\n%s\n", sh->rc, sh->text);
        ASSERT_EQ(sh->rc, 1);
        ASSERT(strstr(sh->text, "candidate changes persistent-schema code; automatic binary rollback is not safe") != NULL);
        ASSERT(strstr(sh->text, "make lint failed") == NULL);
        PASS();
    }
    TEST("ship: explicit forward-only acceptance reaches the heavy gate") {
        dsx_ship_sh_run(sh, &fx, "shipfix-a", NULL, true, "--targets=remote", NULL, false);
        ASSERT(strstr(sh->text, "make lint failed") != NULL);
        PASS();
    }
    TEST("ship: unchanged remote schema reaches the heavy gate") {
        dsx_write(path, head, 0600);
        dsx_ship_sh_run(sh, &fx, "shipfix-a", NULL, false, "--targets=remote", NULL, false);
        ASSERT(strstr(sh->text, "make lint failed") != NULL);
        PASS();
    }
    TEST("ship: missing remote identity refuses before the heavy gate") {
        dsx_write(path, "", 0600);
        dsx_ship_sh_run(sh, &fx, "shipfix-a", NULL, false, "--targets=remote", NULL, false);
        ASSERT_EQ(sh->rc, 1);
        ASSERT(strstr(sh->text, "has no exact rollback build commit") != NULL);
        ASSERT(strstr(sh->text, "make lint failed") == NULL);
        PASS();
    }
    TEST("ship: devfleet missing rollback identity refuses before the gate") {
        (void)setenv("SHIP_TEST_NODE_UNIT", "z23-devfleet-node.service", 1);
        dsx_ship_sh_run(sh, &fx, "shipfix-a", NULL, false, "--targets=remote", NULL, false);
        (void)unsetenv("SHIP_TEST_NODE_UNIT");
        ASSERT_EQ(sh->rc, 1);
        ASSERT(strstr(sh->text, "has no exact rollback build commit") != NULL);
        ASSERT(strstr(sh->text, "make lint failed") == NULL);
        PASS();
    }
    TEST("ship: remote identity read failure refuses before the heavy gate") {
        ASSERT(unlink(path) == 0);
        dsx_ship_sh_run(sh, &fx, "shipfix-a", NULL, false, "--targets=remote", NULL, false);
        ASSERT_EQ(sh->rc, 1);
        ASSERT(strstr(sh->text, "cannot read the running rollback commit") != NULL);
        ASSERT(strstr(sh->text, "make lint failed") == NULL);
        PASS();
    }
    TEST("ship: final check rereads a changed remote identity") {
        char output[2048];
        dsx_write(path, head, 0600);
        ASSERT(dsx_schema_recheck(&fx, prior, output, sizeof(output)) != 0);
        if (!strstr(output, "candidate changes persistent-schema code; automatic binary rollback is not safe"))
            fprintf(stderr, "schema recheck output:\n%s\n", output);
        ASSERT(strstr(output, "early-ok") != NULL);
        ASSERT(strstr(output, "candidate changes persistent-schema code; automatic binary rollback is not safe") != NULL);
        ASSERT(strstr(output, "final-incorrectly-accepted") == NULL);
        PASS();
    }

_test_next:
    return failures;
}

static int dsx_case_rollback_commit(const struct dsx *fx)
{
    int failures = 0; struct dsx_call c; char prior[128], path[DSX_PATH + 64];
    TEST("ship: caller rollback commit detects schema changes on a ready checkout") {
        dsx_git(fx, (const char *const[]){"reset", "-q", "--hard", "origin/main", NULL});
        ASSERT(dsx_run(fx->repo, (const char *const[]){"git", "rev-parse", "HEAD", NULL}, prior, sizeof(prior)) == 0);
        prior[strcspn(prior, "\r\n")] = '\0'; ASSERT(strlen(prior) == 40);
        (void)snprintf(path, sizeof(path), "%s/" DSX_SCHEMA_HEADER, fx->repo);
        dsx_write(path, "#define NODE_DB_SCHEMA_LATEST 999\n", 0644);
        dsx_commit(fx, "landed schema change");
        dsx_git(fx, (const char *const[]){"push", "-q", "origin", "HEAD:main", NULL});
        dsx_ship_with_rollback(&c, fx, "local", "d", prior);
        ASSERT_STR_EQ(dsx_class(&c), "schema_one_way");
        ASSERT_STR_EQ(dsx_str(&c, "schema_one_way.verdict"), "would_refuse");
        ASSERT_STR_EQ(dsx_str(&c, "schema_one_way.baseline"), prior);
        ASSERT_STR_EQ(dsx_str(&c, "schema_one_way.provenance"), "caller_supplied");
        dsx_end(&c);
        dsx_ship_with_rollback(&c, fx, "local", "da", prior);
        ASSERT_STR_EQ(dsx_str(&c, "verdict"), "ready");
        ASSERT_STR_EQ(dsx_str(&c, "schema_one_way.verdict"), "forward_only_accepted");
        dsx_end(&c); PASS();
    } _test_next:;
    return failures;
}
static int dsx_case_rollback_invalid(const struct dsx *fx)
{
    int failures = 0;
    struct dsx_call c;
    char head[128], blob[128];
    TEST("ship: rollback input must identify an exact existing commit") {
        ASSERT(dsx_run(fx->repo, (const char *const[]){"git", "rev-parse", "HEAD", NULL}, head, sizeof(head)) == 0);
        head[strcspn(head, "\r\n")] = '\0';
        ASSERT(dsx_run(fx->repo, (const char *const[]){"git", "rev-parse", "HEAD:README", NULL}, blob, sizeof(blob)) == 0);
        blob[strcspn(blob, "\r\n")] = '\0';
        const char *bad[] = {"HEAD", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                             "0000000000000000000000000000000000000000", blob};
        for (size_t i = 0; i < sizeof(bad)/sizeof(bad[0]); ++i) {
            dsx_ship_with_rollback(&c, fx, "local", "d", bad[i]);
            ASSERT(c.reply.exit_code == ZCL_COMMAND_EXIT_INVALID);
            ASSERT_STR_EQ(c.reply.error.code, "INVALID_INPUT");
            dsx_end(&c);
        }
        dsx_ship_with_rollback(&c, fx, "local", "d", head);
        ASSERT_STR_EQ(dsx_str(&c, "verdict"), "ready");
        ASSERT_STR_EQ(dsx_str(&c, "schema_one_way.verdict"), "none");
        ASSERT(dsx_bool(&c, "schema_one_way.activation_recheck_required"));
        dsx_end(&c);
        dsx_ship(&c, fx, "local", "d");
        ASSERT_STR_EQ(dsx_str(&c, "schema_one_way.baseline"), "origin/main");
        ASSERT(dsx_bool(&c, "schema_one_way.activation_recheck_required"));
        struct json_value null_value; json_init(&null_value);
        ASSERT(json_push_kv(&c.input, "rollback_commit", &null_value));
        zcl_command_reply_free(&c.reply); zcl_command_reply_init(&c.reply, "zcl.dev_ship.v1");
        zcl_native_handle_dev_ship(&c.request, &c.reply);
        ASSERT(c.reply.exit_code == ZCL_COMMAND_EXIT_INVALID);
        json_free(&null_value);
        dsx_end(&c);
        PASS();
    } _test_next:;
    return failures;
}
/* ── the dry run previews the real run's decision ──────────────────────── */

/* A stand-in for the local canonical service: a process whose environment
 * holds the one key the rollback gate reads from the real daemon's. The
 * systemctl shim answers its pid (SHIP_FIXTURE_NODE_PID); the test owns its
 * life, and dsx_node_stop() ends it. */
static pid_t dsx_node_pid = -1;

static void dsx_node_stop(void)
{
    int status = 0;
    if (dsx_node_pid > 0) {
        (void)kill(dsx_node_pid, SIGKILL);
        (void)waitpid(dsx_node_pid, &status, 0);
    }
    dsx_node_pid = -1;
    (void)unsetenv("SHIP_FIXTURE_NODE_PID");
}

/* Run the stand-in built at `commit`, and give ship.sh its pid. The gate
 * reads the environment the moment the shim answers, so the stand-in is not
 * announced until it has exec'd: its end of a pipe is close-on-exec, the
 * kernel closes it inside the execve that also writes the new environment,
 * and the parent waits on the other end for that, with no clock. One whose
 * exec fails closes it too: ship.sh then reads no commit from a process
 * that is gone, and the case says so in ship.sh's own words. */
static void dsx_node_run(const char *commit)
{
    char key[DSX_PATH], pid_text[32], path_env[] = "PATH=/usr/bin:/bin";
    int exec_pipe[2];
    (void)snprintf(key, sizeof(key), "ZCL_AGENT_EXPECT_BUILD_COMMIT=%s", commit);
    dsx_node_stop();
    if (pipe(exec_pipe) != 0 ||
        fcntl(exec_pipe[1], F_SETFD, FD_CLOEXEC) == -1)
        dsx_die("cannot pipe the stand-in node for", commit);
    pid_t pid = fork();
    if (pid == 0) {
        (void)close(exec_pipe[0]);
        char *const node_env[] = { key, path_env, NULL };
        execle("/bin/sleep", "sleep", "600", NULL, node_env);
        _exit(127);
    }
    (void)close(exec_pipe[1]);
    if (pid < 0) {
        (void)close(exec_pipe[0]);
        dsx_die("cannot fork the stand-in node for", commit);
    }
    dsx_node_pid = pid;
    char byte;
    if (read(exec_pipe[0], &byte, 1) < 0)
        dsx_die("cannot wait for the stand-in node for", commit);
    (void)close(exec_pipe[0]);
    (void)snprintf(pid_text, sizeof(pid_text), "%d", (int)dsx_node_pid);
    (void)setenv("SHIP_FIXTURE_NODE_PID", pid_text, 1);
}

/* ship.sh --dry-run must preview the decision the real run makes, read from
 * the live node's rollback commit rather than from origin/main: the fixture
 * holds a LANDED schema change (HEAD == origin/main, as a ship from main
 * always is), which a diff against origin/main cannot see. The native plan
 * told that commit says would_refuse (dsx_case_rollback_commit); the shell
 * preview, reading it from a running node, must agree. */
static int dsx_case_live_rollback(const struct dsx *fx, struct dsx_sh *sh)
{
    int failures = 0;
    char prior[42], head[42], line[160], path[DSX_PATH + 64];
    TEST("ship: dry run previews the refusal a landed schema change gets") {
        ASSERT(dsx_run(fx->repo, (const char *const[]){ "git", "rev-parse", "HEAD~1", NULL },
                       prior, sizeof(prior)) == 0);
        ASSERT(dsx_run(fx->repo, (const char *const[]){ "git", "rev-parse", "HEAD", NULL },
                       head, sizeof(head)) == 0);
        prior[strcspn(prior, "\r\n")] = '\0';
        head[strcspn(head, "\r\n")] = '\0';
        ASSERT(strlen(prior) == 40 && strlen(head) == 40);
        struct dsx_call c;
        char verdict[40] = "";
        dsx_ship_with_rollback(&c, fx, "local", "d", prior);
        if (dsx_str(&c, "schema_one_way.verdict"))
            (void)snprintf(verdict, sizeof(verdict), "%s", dsx_str(&c, "schema_one_way.verdict"));
        dsx_end(&c);
        ASSERT_STR_EQ(verdict, "would_refuse");
        dsx_node_run(prior);
        dsx_ship_sh(sh, fx, "local", NULL, false, "--targets=local", NULL);
        if (!strstr(sh->text, "WOULD REFUSE: local candidate changes persistent-schema code"))
            fprintf(stderr, "live rollback preview rc=%d output:\n%s\n", sh->rc, sh->text);
        ASSERT_EQ(sh->rc, 0);
        ASSERT(strstr(sh->text, "WOULD REFUSE: local candidate changes persistent-schema code; local automatic rollback cannot yet be safely disarmed") != NULL);
        ASSERT(strstr(sh->text, "the real run would refuse before installing anything") != NULL);
        ASSERT(strstr(sh->text, "would install") == NULL);
        ASSERT_STR_EQ(sh->cls, "");
        ASSERT(!sh->forward_only);
        PASS();
    }
    TEST("ship: with acceptance the dry run previews the forward-only deploy") {
        dsx_ship_sh(sh, fx, "local", NULL, true, "--targets=local", NULL);
        ASSERT_EQ(sh->rc, 0);
        ASSERT(strstr(sh->text, "WOULD REFUSE") == NULL);
        ASSERT(strstr(sh->text, "local (dry run) FORWARD-ONLY (ZCL_SHIP_ACCEPT_ONE_WAY_SCHEMA=1): schema file(s) changed: ") != NULL);
        ASSERT(strstr(sh->text, "automatic rollback is DISARMED") != NULL);
        ASSERT(strstr(sh->text, "would install the frozen candidate + workers transactionally") != NULL);
        ASSERT(strstr(sh->text, "the real run would refuse") == NULL);
        ASSERT(!sh->forward_only);
        PASS();
    }
    TEST("ship: a node at the candidate's own commit previews an armed rollback") {
        dsx_node_run(head);
        dsx_ship_sh(sh, fx, "local", NULL, false, "--targets=local", NULL);
        (void)snprintf(line, sizeof(line), "local (dry run) persistent-schema code unchanged from %.12s", head);
        if (!strstr(sh->text, line))
            fprintf(stderr, "unchanged preview rc=%d output:\n%s\n", sh->rc, sh->text);
        ASSERT_EQ(sh->rc, 0);
        ASSERT(strstr(sh->text, line) != NULL);
        ASSERT(strstr(sh->text, "WOULD REFUSE") == NULL);
        ASSERT(strstr(sh->text, "FORWARD-ONLY") == NULL);
        ASSERT(strstr(sh->text, "would install the frozen candidate + workers transactionally") != NULL);
        PASS();
    }
    TEST("ship: no running local node previews the refusal, not an install") {
        dsx_node_stop();
        dsx_ship_sh(sh, fx, "local", NULL, false, "--targets=local", NULL);
        ASSERT_EQ(sh->rc, 0);
        ASSERT(strstr(sh->text, "WOULD REFUSE: local canonical service must be running before ship") != NULL);
        ASSERT(strstr(sh->text, "would install") == NULL);
        PASS();
    }
    TEST("ship: the remote dry run previews each host's refusal") {
        (void)snprintf(path, sizeof(path), "%s/ship-prior", fx->home);
        dsx_write(path, prior, 0600);
        dsx_ship_sh(sh, fx, "shipfix-a shipfix-b", NULL, false, "--targets=remote", NULL);
        if (!strstr(sh->text, "WOULD REFUSE: shipfix-a candidate changes persistent-schema code"))
            fprintf(stderr, "remote preview rc=%d output:\n%s\n", sh->rc, sh->text);
        ASSERT_EQ(sh->rc, 0);
        ASSERT(strstr(sh->text, "WOULD REFUSE: shipfix-a candidate changes persistent-schema code; automatic binary rollback is not safe") != NULL);
        ASSERT(strstr(sh->text, "WOULD REFUSE: shipfix-b candidate changes persistent-schema code") != NULL);
        ASSERT(strstr(sh->text, "the real run would refuse before installing anything") != NULL);
        ASSERT(strstr(sh->text, "would install") == NULL);
        ASSERT_STR_EQ(sh->cls, "");
        PASS();
    }
    TEST("ship: the remote dry run previews an accepted forward-only deploy") {
        dsx_ship_sh(sh, fx, "shipfix-a shipfix-b", NULL, true, "--targets=remote", NULL);
        ASSERT_EQ(sh->rc, 0);
        ASSERT(strstr(sh->text, "WOULD REFUSE") == NULL);
        ASSERT(strstr(sh->text, "(dry run) shipfix-a FORWARD-ONLY: schema code changed since") != NULL);
        ASSERT(strstr(sh->text, "would install candidate + workers + restart + verify") != NULL);
        PASS();
    }
    TEST("ship: the remote dry run previews a host with unchanged schema") {
        dsx_write(path, head, 0600);
        dsx_ship_sh(sh, fx, "shipfix-a shipfix-b", NULL, false, "--targets=remote", NULL);
        ASSERT_EQ(sh->rc, 0);
        ASSERT(strstr(sh->text, "rollback   shipfix-a persistent-schema code unchanged from ") != NULL);
        ASSERT(strstr(sh->text, "WOULD REFUSE") == NULL);
        ASSERT(strstr(sh->text, "would install candidate + workers + restart + verify") != NULL);
        PASS();
    }
    TEST("ship: a rollback commit the repo does not hold previews each leg's own refusal") {
        static const char bogus[] = "0123456789abcdef0123456789abcdef01234567";
        dsx_write(path, bogus, 0600);
        dsx_ship_sh(sh, fx, "shipfix-a shipfix-b", NULL, false, "--targets=remote", NULL);
        (void)snprintf(line, sizeof(line), "WOULD REFUSE: shipfix-a rollback commit %s is unavailable locally", bogus);
        if (!strstr(sh->text, line))
            fprintf(stderr, "unavailable prior preview rc=%d output:\n%s\n", sh->rc, sh->text);
        ASSERT_EQ(sh->rc, 0);
        ASSERT(strstr(sh->text, line) != NULL);
        ASSERT(strstr(sh->text, "would install") == NULL);
        dsx_node_run(bogus);
        dsx_ship_sh(sh, fx, "local", NULL, false, "--targets=local", NULL);
        (void)snprintf(line, sizeof(line), "WOULD REFUSE: local rollback commit %s is unavailable", bogus);
        if (!strstr(sh->text, line))
            fprintf(stderr, "unavailable local prior preview rc=%d output:\n%s\n", sh->rc, sh->text);
        ASSERT_EQ(sh->rc, 0);
        ASSERT(strstr(sh->text, line) != NULL);
        ASSERT(strstr(sh->text, "would install") == NULL);
        PASS();
    }
    TEST("ship: a rollback commit that is not a commit id previews each leg's own refusal") {
        dsx_write(path, "not-a-commit", 0600);
        dsx_ship_sh(sh, fx, "shipfix-a shipfix-b", NULL, false, "--targets=remote", NULL);
        ASSERT_EQ(sh->rc, 0);
        ASSERT(strstr(sh->text, "WOULD REFUSE: shipfix-a has no exact rollback build commit; refusing a schema-unsafe restart") != NULL);
        ASSERT(strstr(sh->text, "WOULD REFUSE: shipfix-b has no exact rollback build commit") != NULL);
        ASSERT(strstr(sh->text, "would install") == NULL);
        dsx_node_run("not-a-commit");
        dsx_ship_sh(sh, fx, "local", NULL, false, "--targets=local", NULL);
        if (!strstr(sh->text, "WOULD REFUSE: local node has no exact rollback build commit"))
            fprintf(stderr, "non-commit local prior preview rc=%d output:\n%s\n", sh->rc, sh->text);
        ASSERT_EQ(sh->rc, 0);
        ASSERT(strstr(sh->text, "WOULD REFUSE: local node has no exact rollback build commit; refusing a schema-unsafe restart") != NULL);
        ASSERT(strstr(sh->text, "would install") == NULL);
        PASS();
    }
    TEST("ship: a gate that cannot run previews cannot-compare, never a verdict") {
        (void)snprintf(path, sizeof(path), "%s/build/bin/z23-ship-gate", fx->repo);
        ASSERT(unlink(path) == 0);
        /* SHIP_MAKE is true in the fixture: nothing rebuilds the gate. */
        dsx_node_run(prior);
        dsx_ship_sh(sh, fx, "local", NULL, true, "--targets=local", NULL);
        if (!strstr(sh->text, "WOULD REFUSE: local cannot compare persistent-schema code"))
            fprintf(stderr, "unrunnable gate, local preview rc=%d output:\n%s\n", sh->rc, sh->text);
        ASSERT_EQ(sh->rc, 0);
        ASSERT(strstr(sh->text, "WOULD REFUSE: local cannot compare persistent-schema code") != NULL);
        ASSERT(strstr(sh->text, "FORWARD-ONLY") == NULL);
        ASSERT(strstr(sh->text, "would install") == NULL);
        (void)snprintf(path, sizeof(path), "%s/ship-prior", fx->home);
        dsx_write(path, prior, 0600);
        dsx_ship_sh(sh, fx, "shipfix-a shipfix-b", NULL, true, "--targets=remote", NULL);
        if (!strstr(sh->text, "WOULD REFUSE: shipfix-a cannot compare persistent-schema code"))
            fprintf(stderr, "unrunnable gate, remote preview rc=%d output:\n%s\n", sh->rc, sh->text);
        ASSERT_EQ(sh->rc, 0);
        ASSERT(strstr(sh->text, "WOULD REFUSE: shipfix-a cannot compare persistent-schema code") != NULL);
        ASSERT(strstr(sh->text, "WOULD REFUSE: shipfix-b cannot compare persistent-schema code") != NULL);
        ASSERT(strstr(sh->text, "FORWARD-ONLY") == NULL);
        ASSERT(strstr(sh->text, "would install") == NULL);
        dsx_copy_binary_into_repo(fx, "build/bin/z23-ship-gate");
        PASS();
    }
_test_next:
    dsx_node_stop();
    return failures;
}

int test_dev_ship(void);
int test_dev_ship(void)
{
    struct dsx fx = { 0 };
    struct dsx_sh *sh = dsx_sh_new();
    char source_id[96] = "";
    int failures = 0;
    dsx_paths(&fx);
    dsx_env_enter(&fx);
    dsx_fixture(&fx);
    failures += dsx_case_fixture_env();
    failures += dsx_case_targets(&fx, sh);
    failures += dsx_case_proof_and_names(&fx, sh);
    failures += dsx_case_ready(&fx, sh, source_id);
    failures += dsx_case_gate(&fx, sh, source_id);
    failures += dsx_case_dirty_behind(&fx, sh);
    failures += dsx_case_ahead(&fx, sh);
    failures += dsx_case_rule();
    failures += dsx_case_containment(&fx);
    failures += dsx_case_remote_schema_preflight(sh);
    failures += dsx_case_rollback_commit(&fx);
    failures += dsx_case_rollback_invalid(&fx);
    failures += dsx_case_live_rollback(&fx, sh);
    dsx_env_leave(&fx);
    free(sh);
    printf(failures == 0 ? "test_dev_ship: all passed\n"
                         : "test_dev_ship: FAILED\n");
    return failures;
}
#endif
