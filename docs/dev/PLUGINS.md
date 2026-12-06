<!-- Copyright 2026 Rhett Creighton - Apache License 2.0 -->

# Signed plugin store

`z23 plugin` keeps plugin executables under `~/.z23/plugins`. A plugin is
installed only when its manifest is strictly formed, its detached Ed25519
signature verifies against a key listed in `publisher_keys`, and the executable
matches the SHA3-512 in the signed manifest. The daemon is not involved: these
commands read and write files only.

## Layout

```text
~/.z23/plugins/
  publisher_keys                      one public key per line
  NAME/
    generations/<SHA3-512 hex>/
      NAME                          executable, mode 0555 on POSIX
      NAME.plugin.json              manifest, mode 0444 on POSIX
      NAME.plugin.sig               signature, mode 0444 on POSIX
    current    -> generations/<id>  symbolic link on POSIX
    last-good  -> generations/<id>  symbolic link on POSIX
```

The generation id is the SHA3-512 of the signed manifest (domain-tagged, as
signed) as 128 lowercase hex characters. It covers the capabilities and the
executable hash, so the same executable under new capabilities is a new
generation. Generations stored under the executable hash still work. Installing stores a generation and leaves `current` alone.
On POSIX, `switch` and `rollback` replace the links by creating a temporary
symbolic link beside them and renaming it over the old one, so a reader sees
the old or the new target and never a missing link. An interrupted swap leaves
`current` unchanged; the next swap removes the leftover temporary link.

On Windows, `current` and `last-good` are ordinary private files, opened and
validated through the retained directory capability. Each contains exactly
141 bytes: `generations/`, 128 lowercase hex characters, then one LF byte,
with no NUL or extra bytes. A flushed temporary file is atomically published
over the old pointer. Reparse points and malformed pointer files are refused.
If a namespace move completes but its final identity or durability proof
fails, the operation reports `PLUGIN_IO` and preserves the involved files
for reconciliation; an error alone does not prove that the move did not occur.

## Permissions

On POSIX, `publisher_keys` must be a regular file owned by you and not writable
by group or others. `~/.z23/plugins`, each `NAME` directory and each
`generations` directory must be real directories with the same ownership and
mode rule. Nothing inside the store may be a symbolic link except `current`
and `last-good`, whose targets must have the form `generations/<128 hex>`.
A violation is refused with `PLUGIN_KEYS_INSECURE`.

On Windows, the store directories, `publisher_keys`, signing keys and generation
pointer files use protected ACLs owned by the current account, granting full
access only to that account and SYSTEM, with no inherited or additional ACEs.
Signing keys and `publisher_keys` also require an existing owner-private parent
directory with this ACL. An existing pack output directory must be private;
a new output directory is created private. Reparse points are refused.
Insecure signing keys or key parents report `PLUGIN_KEY_INSECURE`; insecure
publisher key files or store directories report `PLUGIN_KEYS_INSECURE`.

Windows storage operations do not enable plugin execution or establish a
confinement guarantee. `plugin run` remains Linux-only and refuses other hosts
with `PLUGIN_RUN_PLATFORM`.

## Manifest

`NAME.plugin.json` contains only the keys below. An unknown or repeated key is
refused. `arch` is required for interface 3 and forbidden otherwise.

```json
{
  "schema": "z23.plugin.v1",
  "name": "hello",
  "version": "1.0.0",
  "interface_version": 1,
  "sha3_512": "<128 lowercase hex: SHA3-512 of the executable>",
  "capabilities": ["fs.read", "clock"]
}
```

- `name`: 1 to 32 characters from `a-z`, `0-9`, `-`; it must match the file
  name `NAME.plugin.json`.
- `version`: 1 to 64 characters from `A-Za-z0-9.+-`.
- `interface_version`: 1 (resident daemon), 2 (native one-shot), or 3
  (deterministic RV64 one-shot). Interfaces 2 and 3 run through `plugin call`.
- `arch`: exactly `riscv64-z23-user` for interface 3.
- `capabilities`: distinct entries from `fs.read`, `fs.write`, `net.client`,
  `net.server`, `process.spawn`, `clock`, `ui.panel`, `chain.read`, `state`,
  `events.append`, and `wallet.request`. The last is accepted in a manifest
  but is always refused as a host call; it grants no wallet authority.
<!-- claim: symbol-present pm_capabilities contexts/commons/modules/plugin/src/plugin_manifest.c # manifest capability vocabulary -->

## Signature

`NAME.plugin.sig` is a JSON object with exactly `sig_alg`, `public_key` and
`signature`:

```json
{"sig_alg":"ed25519","public_key":"<64 hex>","signature":"<128 hex>"}
```

`sig_alg` must be `ed25519`. The signature covers the 64-byte SHA3-512 digest
of the bytes `z23.plugin.manifest.v1`, one NUL byte, and the exact bytes of
`NAME.plugin.json`. Any edit to the manifest, including whitespace, invalidates
it.

## Publishing a plugin

`z23 plugin keygen` creates a signing key and `z23 plugin pack` writes the
manifest, the detached signature and a copy of the executable that
`z23 plugin install` accepts. Neither command contacts the daemon.

```sh
z23 plugin keygen ./publisher.key
z23 plugin pack ./hello --name=hello --version=1.0.0 --key=./publisher.key \
    --cap=fs.read,clock --dir=./dist
```

`keygen` reports the public key without printing the secret. After checking the
key, assign the verified public key from the keygen result to `publisher_public_key`;
the receiving owner can then list it and install the manifest:

```sh
z23 plugin publisher "$publisher_public_key"
z23 plugin install ./dist/hello.plugin.json
```

`pack` writes the executable, manifest and detached signature into `dist`.

- **Key file.** Exactly the 32-byte Ed25519 seed (RFC 8032), the same form as
  the onion vanity seed. `keygen` creates it exclusively from the host CSPRNG,
  with mode 0600 on POSIX or the protected Windows ACL above, and refuses an
  existing path with `PLUGIN_KEY_EXISTS`. Windows requires the owner-private
  key parent for both creation and loading. A failed durability observation
  can leave an exclusively created private key for owner reconciliation;
  `keygen` still refuses to overwrite it. `pack`
  refuses a key file that is not a regular file you own, that group or others
  can access, that is a symbolic link (`PLUGIN_KEY_INSECURE`), or whose size is
  not 32 bytes (`PLUGIN_KEY_MALFORMED`).
- **Arguments.** `--name` and `--version` follow the manifest rules above.
  `--cap` is a comma-separated list of distinct capabilities, or a JSON array
  through `--input`; it is optional. `--dir` is the output directory, created
  when missing (default: the current directory). `--interface` is 1, 2 or 3
  (default 1). Interface 3 writes `arch: "riscv64-z23-user"` into the signed
  manifest.
- **Reproducible output.** The manifest lists capabilities in vocabulary order
  and Ed25519 signing is deterministic, so equal inputs give byte-identical
  files. The executable is hashed while it is copied, so the signed digest is
  that of the bytes in the output directory. Existing outputs of the same name
  are overwritten. Each of the three files is replaced atomically through a
  temporary sibling and a rename, but not as a set: a failure part way can
  leave a manifest, signature and executable that do not match, which
  `install` refuses. On POSIX, `--dir` follows a symbolic link and creates only
  the last missing path level, with mode 0700. Windows requires a real private
  output directory and refuses reparse points.
- **Signature.** The signature covers the manifest bytes exactly as written,
  ending with one newline, as described under Signature.

## Publisher keys

`~/.z23/plugins/publisher_keys` holds one full Ed25519 public key per line as 64
hex characters. Blank lines are ignored; any other line is refused. The file
must exist and name at least one key to verify a plugin. Earlier builds read the
key list from a different file name; move its lines to publisher_keys.

```sh
z23 plugin publisher "$publisher_public_key"
```

## Commands

Use `z23 discover help plugin` and `z23 discover describe plugin.<command>`
for the current command inputs. The app journey is in
[PLUGIN_APPS.md](../commons/PLUGIN_APPS.md).
### Development loop: `plugin dev`

```sh
z23 plugin dev ./hello                     # key, pack, publisher, install, switch
```

`plugin dev DIR` takes the built executable `DIR/NAME` (`NAME` is the last
component of `DIR` unless `name=` is given; `version=` defaults to
`0.0.0-dev`, `cap=` and `interface=` are as for `pack`). It creates the
developer key `~/.z23/plugin_dev.key` only when it is missing (`key=` names
another), packs into `DIR/dist`, lists the key as a publisher key when it is
not listed, installs the packed generation and makes it current. The reply
lists each step and carries the new generation id and its `sequence`, the
number of generations stored for the plugin. A running `plugin run` restarts
on the new generation when it receives SIGHUP. A failed step is named in the
refusal and the current generation stays active. The command calls the store
functions directly; it does not spawn the CLI and does not send the signal.

- `install` verifies the source files, copies them to a staging directory,
  verifies the copy again, then renames it into `generations/`. Installing a
  generation that is already stored and verifies reports `already_present` and
  changes nothing. A stored generation that fails verification is moved aside
  and replaced by the verified staged copy, so `current` never keeps pointing
  at a broken generation.
- `list` prints, for each plugin, `current`, `last_good` and every stored
  generation, plus `current_state`, `last_good_state` and `generations_state`.
  Each state is `ok`, `missing`, `unreadable` or `corrupt`. Empty ids or an empty
  generation list do not mean missing when the corresponding state reports a
  read failure. A missing store root yields an empty list; failure to open or
  completely enumerate an existing root is refused with `PLUGIN_IO`.
- `status NAME` reports the named plugin's `current` and `last_good` ids,
  `generations` count and the same state fields. It refuses an `unreadable` or
  `corrupt` part with `PLUGIN_IO`, while `list` reports those per-plugin states.
  A missing named plugin is `PLUGIN_NOT_INSTALLED`. Status scans the store but
  verifies no signatures, hashes no executables and starts nothing; `work`
  reports `scanned`, `verified` (0) and `hashed` (0). These state reads do not
  establish that a generation's signed files verify.
- `switch` verifies the generation again, sets `last-good` to the previous
  `current`, then points `current` at the generation. Switching to the
  generation that is already current changes nothing.
- `rollback` verifies the `last-good` generation again and points `current` at
  it. With no recorded last-good the refusal is `PLUGIN_NO_LAST_GOOD`.
- `uninstall` removes one generation, or the whole plugin when no generation
  is named. A generation that is current or last-good is
  `PLUGIN_UNINSTALL_ACTIVE`. A live supervisor registration is `PLUGIN_BUSY`.
  An entry the store did not write is `PLUGIN_UNINSTALL_LAYOUT`, and nothing
  is removed. Plugin `data` and `state` stay.
- `stop` signals only the process whose pid and start token match the
  registration. A token that does not match is refused and that process is
  left running.

`install`, `switch`, `rollback`, `uninstall` and `stop` are owner commands and are never accepted
from a mesh peer. Their authority is the publisher signature checked against
the owner's publisher key file on every install, switch and rollback; the node daemon
state is untouched.

### Agent loop: edit, develop, call, roll back

The harness case `plugin dev hot-swaps` (`tests/harness/src/test_lab_promote.c`)
proves this sequence in one process, with no restart between steps:

```text
plugin.dev dir=DIR file=SRC cases=[...] name=NAME     # build, prove, sign, install, switch
plugin.call name=NAME stdin=...                       # runs generation 1
(edit SRC; repeat the same plugin.dev call)            # generation 2, current
plugin.call name=NAME stdin=...                       # runs generation 2 at once
plugin.rollback name=NAME                             # current is generation 1
plugin.call name=NAME stdin=...                       # generation 1 output again
plugin.switch name=NAME generation=<gen 2 id>         # forward again
```

`DIR` must exist and receives the packed files under `DIR/dist`; no prebuilt
executable or copy step is needed. `NAME` defaults to the last component of
`DIR`, and `version` defaults to `0.0.0-dev`. Source mode always builds an
interface 2 plugin and requires `cases`. It composes `lab.promote`: every case
must pass against a fresh sanitized build and then against the confined static
release image before signing and activation. The successful reply's `proof`
object carries `lab_root`, `cases_passed` and `release_sha3_512`.

The store then holds two signed generations. A source that fails its cases or
does not compile leaves the previous generation current and answering
`plugin.call`. The developer key is prepared before the lab proof, so a
first-use refusal can leave that key; it does not install or switch a
generation. Source-mode lab refusals retain their original `LAB_*` code and
evidence. Promotion requires `sanitize=true` (the default); disabling it or
an unavailable sanitizer returns `LAB_PROMOTE_SANITIZER_REQUIRED` before
packing. Both builds use the same loaded source bytes even if the source file
changes during the call. `timeout_ms` and `mem_mb` have the same meaning as
for `lab.promote`.
With `include-source=true`, source mode also writes `NAME.c` and `cases.json`
into `DIR/dist` for reproduction. Set it on every edit you intend to share.

<!-- claim: symbol-present pdv_source_dev tools/command/native_plugin_dev_command.c # one-call source proof and activation -->
<!-- claim: symbol-present lp_case_hotswap tests/harness/src/test_lab_promote.c # source edit, hot swap, refusal and rollback journey -->

#### Gated hot swap in one step

An agent that has built an executable can gate and swap it in one call:

```sh
z23 plugin dev dir=./upper interface=2 cases='[{"name":"up","stdin":"abc\n","expect_stdout":"ABC\n"}]'
z23 plugin call name=upper stdin=abc   # runs the new generation at once
z23 plugin rollback name=upper         # previous generation current again
```

A bare `key=value` word is the same as `--key=value` when the command declares
`key` as an input and either every positional slot is already filled or the
next unfilled slot is `key` (`name=upper`, `dir=./upper`, `cases=[...]`). Any
other word stays positional, so free text and paths containing `=` are
unchanged; a value that begins with its own slot name and `=` is written
`--K=K=...`.

`cases` is the array `lab.promote` takes: 1..256 objects with `name` and
optional `stdin`, `args`, `expect_stdout`, `expect_exit`. Before any key, pack,
publish, install or switch, `plugin dev` runs each case against `DIR/NAME`
through the lab's case runner, confined as `plugin.call` runs a plugin. Any
failing case refuses with `PLUGIN_DEV_CASES_FAILED`: `error.message` names the
first failing case and `error.evidence` carries its `name: diff` (the first
differing line, the exit code, or the signal). A `cases` value that is not a
valid array refuses with `PLUGIN_DEV_BAD_CASES`; a host that cannot confine the
run, or lab state that cannot be prepared, refuses with
`PLUGIN_DEV_CASES_UNAVAILABLE`. Every refusal leaves the store untouched, so
the current generation keeps answering `plugin.call`. Without `cases` the
command behaves as before.

## Publisher keys and first use

See [Publishing a plugin](#publishing-a-plugin) for key creation, publisher
pinning and installation. Installation stores a generation but does not
select it; the owner must switch before a call can use it.
## Running a plugin

`z23 plugin run NAME` verifies the `current` generation again and starts its
executable as a confined child. It runs until interrupted, or for the given
number of seconds (1 to 86400); `SIGHUP` restarts only this plugin on the
current generation (`plugin_run_reload`). Local supervision does not require a
daemon. A granted chain host call uses the configured node's canonical
read-only RPC authority. Linux only: other hosts refuse with
`PLUGIN_RUN_PLATFORM`.

**Requirements.** Linux with seccomp and Landlock ABI 3 or newer (kernel 6.2),
because ABI 3 is the first to handle file truncation; below that
`z23 plugin run` refuses with `PLUGIN_RUN_SANDBOX` and starts nothing.

**Image.** The executable must be a static ELF (no `PT_INTERP`). Each start
verifies the generation again and takes the executable's SHA3-512 from the
manifest whose signature was just verified (one read of the manifest and
signature). The executable is then opened once and hashed through that
descriptor; a symbolic link, a non-regular file or bytes that differ from the
signed SHA3-512 are refused. The launcher pins a descriptor to the same inode,
proves its SHA3-256 and file identity against the hashed one, and starts the
plugin with `fexecve` from that pinned descriptor, so the bytes that run are
the bytes that were signed.

**Confinement.** `no_new_privs`; limits of 256 MiB address space, 300 CPU
seconds, 1 MiB per file, 64 descriptors and no core files; Landlock that allows
reading and executing the image and, when the manifest grants `fs.read` or
`fs.write`, access to the data directory only (read-only for `fs.read`; read,
write, create and truncate for `fs.write`); and a seccomp deny-list that kills
the process on the socket family, `ptrace` and `process_vm_*`, the mount and
namespace calls, `bpf`, kernel module and keyring calls, `io_uring`,
`fork`/`vfork`, `setsid`/`setpgid`, `open_by_handle_at`, signalling other
processes (`kill`, `tkill`, `tgkill`, `rt_sigqueueinfo`, `pidfd_open`,
`pidfd_send_signal`, `pidfd_getfd`) and the metadata calls Landlock does not
cover (`chmod`, `fchmod`, `fchmodat`, `fchmodat2`, the `setxattr` and
`removexattr` families, `utimensat`, `utimes`, `futimesat`). Threads are
allowed (`clone` with `CLONE_THREAD`); `clone3` answers `ENOSYS`; mappings that
are both writable and executable are refused. `stdin`, `stdout` and `stderr` are
`/dev/null`. The child starts with an empty signal mask and every signal at its
default action, and is killed if the supervisor exits; the parent-death signal
follows the thread that spawned it, so a supervisor that spawns from a worker
thread must keep that thread alive. `abort()`, `raise()` and `pthread_kill` end
as `SIGSYS` under this profile, because they signal through `tgkill`. The caller
owns process-wide signal state: `SIGCHLD` must be at its default action while a
run is open, otherwise the kernel discards the plugin's exit status and the
supervisor reports it as lost (exit code -1, signal 0). `z23 plugin run` sets
this up.

**Descriptors.** The child holds no descriptor except the ones its manifest
grants, numbered from 3 in this order, and announces them in the environment
variable `Z23_PLUGIN_FDS` (the only variable set), for example
`control=3,data.dir=4,log=5`:

| Name | Granted | Descriptor |
| --- | --- | --- |
| `control` | always | A stream socket to the supervisor. |
| `data.dir` | `fs.read` or `fs.write` | `~/.z23/plugins/NAME/data`, opened as a directory; created with mode 0700 when absent. |
| `log` | always | Write end of a pipe; each line is printed to the supervisor's standard error prefixed with the plugin name, control bytes other than tab replaced by `?`. |

`clock` needs no descriptor. `net.client`, `net.server`, `process.spawn` and
`ui.panel` have no descriptor yet and are refused with
`PLUGIN_RUN_CAPABILITY`, naming the capability. `argv` is
`<image> --resident <launch nonce>`.

**Health ping.** On the control socket the supervisor sends an 81-byte frame:
the 16-byte magic `z23-plg-ping-v1` (NUL padded) and a fresh 64-hex token with
its NUL. The plugin answers with one `z23-res-run-v1` result frame
(`struct resident_result_header` from `platform/resident_launch.h`) that carries
the launch nonce and a 64-byte payload equal to the token. A reply under another
nonce or token does not count. The stop frame `z23-res-stop-v1` has the same
size; the plugin should exit when it reads one. A ping unanswered for 2 s is
missed; 2 consecutive misses kill the child.

**Restart.** An exit or a kill after missed pings restarts the child after 250
ms, doubling per consecutive crash up to 30 s. A child that stays healthy for
10 s clears the crash count and the delay. Three consecutive crashes of one
generation restore the `last-good` generation once, provided `current` still
names that failing generation. The comparison and restoration share the store's
mutation lock, so a newer selection is preserved. Explicit `rollback` remains
unconditional. After automatic restoration, `current` names the restored
generation; if there is no `last-good` generation, or it also
crashes, the supervisor keeps retrying at the capped delay and changes no link.

<!-- claim: symbol-present plugin_store_rollback_if_current contexts/commons/modules/plugin/src/plugin_store.c # automatic fallback compares selection under lock -->

**Result.** The command reports `generation`, `restarts`, `pings_ok`,
`fell_back` and the last `detail`. `PLUGIN_RUN_*` refusals carry a next action;
a store refusal (for example `PLUGIN_EXE_HASH`) is reported under its own code.

## Host calls

A resident plugin may send host calls to its supervisor over the control
socket. The local `plugin run` command attaches `chain.tip`,
`chain.header_by_height`, and `log.write` through a dedicated read-only
`node.db` connection and canonical `getchaintip`/`getblockhash` RPC reads.
State and event handlers are not attached, so those methods receive
`UNAVAILABLE` and cannot write. An admitted call without a live handler also
receives `UNAVAILABLE`; an RPC or database failure is a typed `HANDLER` error.

A host-call frame is told apart from a ping by its leading byte, which is
`0x00`; the frame carries a protocol version, a kind, a method id and a bounded
payload (`plugin_hostcall.h`). The supervisor replies on the same socket, and
a broken frame ends the stream, so the child is restarted. Calls are rate
bounded per child; a call past the bound is deferred to the next one-second
window.
<!-- claim: symbol-present zcl_native_handle_plugin_run tools/command/native_plugin_command.c # local runner options -->
<!-- claim: symbol-present prs_take_hostcall contexts/commons/modules/plugin/src/plugin_run_control.c # supervisor dispatch -->

**Capabilities.** The manifest declares what the plugin may call, and the
grants are taken from the verified manifest at each start:

- `chain.read` allows `chain.tip` and `chain.header_by_height`.
- `state` allows `state.get` and `state.put`.
- `events.append` allows `event.append`.

`log.write` needs no capability. `wallet.request` is never granted, whatever
the manifest declares: the method is listed but not built, so it is refused.

**Refusal codes.** A reply carries one of these codes instead of a result:

- `DENIED`: the manifest did not grant the capability. It is checked before
  any handler runs.
- `PLANNED`: the method is listed but not built (`wallet.request`).
- `UNAVAILABLE`: an otherwise admitted call has no supplied handler.
- `HANDLER`: the handler failed or broke its contract.
- `ARGUMENT`, `TRUNCATED`, `OVERSIZE`, `UNDERSIZE`, `VERSION`, `KIND`,
  `METHOD`, `PAYLOAD`, `BUFFER`: the frame or the reply buffer is malformed
  or out of bounds.

Proof: `make t-fast-exact ONLY=plugin_run_hostcall` runs a signed fixture
plugin under `plugin run` against a small fixture chain.
<!-- claim: file-present tools/command/native_plugin_host.c -->

## One-shot plugins (interface 2)

A plugin whose manifest has `interface_version` 2 is a plain program, not a
resident daemon: `z23 plugin call NAME` runs its `current` generation once with
`stdin` in, and returns the exit code or signal, `stdout`, `stderr` (bounded
like `lab.run`), `elapsed_ms`, and the plugin's `name`, `version`, `sha3_512` and
`generation`. `pack` takes `--interface=1|2|3` (default 1); `install` and
`switch` accept all three versions and refuse any other.

```sh
cc -std=c23 -O1 -static -o upper upper.c
z23 plugin keygen ./publisher.key          # assign its verified public key to publisher_public_key
z23 plugin pack ./upper --name=upper --version=1.0.0 --key=./publisher.key --interface=2 --dir=./dist
z23 plugin install ./dist/upper.plugin.json
z23 plugin switch upper <128-hex generation>
z23 plugin call upper --stdin=abc          # run.stdout is "ABC"
```

- The signature, publisher key and executable SHA3-512 are verified again immediately
  before each start; a changed executable is refused with `PLUGIN_EXE_HASH` and
  never runs.
- The program runs through the lab's confined runner (see
  [LAB.md](LAB.md#confinement)): Landlock, seccomp, no network, no `fork`, a
  private working directory removed afterwards, resource limits. Declared
  capabilities are recorded and verified but grant nothing beyond that.
- `call` takes `stdin` (at most 65536 bytes), `args` (at most 32 strings) and
  `timeout_ms` (1 to 60000, default 5000).
- `plugin run` refuses interfaces 2 and 3, and `plugin call` refuses interface
  1, with `PLUGIN_INTERFACE`.
- Interface 2 is Linux-only: other hosts refuse with `PLUGIN_RUN_PLATFORM`; a
  host without Landlock and seccomp refuses with `PLUGIN_RUN_SANDBOX`.

## Portable RV64 plugins (interface 3)

An interface-3 plugin is a static little-endian riscv64 ELF whose signed
manifest says `arch: "riscv64-z23-user"`. `plugin call` hashes the exact bytes
it passes to `rvuser`, then emulates them with the same instruction, syscall,
and memory budgets on Linux, macOS, and Windows. The image is at most 8 MiB;
guest memory is 16 MiB. `timeout_ms` selects 10,000 work units and four
syscalls per millisecond. Standard input, arguments, and both output captures
are bounded at 64 KiB. No host environment, clock, process, network, or
filesystem access is inherited. A declared `clock` capability returns a fixed
zero timestamp; other clock requests fail.

The only guest file is `/.z23/hostcall`, opened read-write without creation or
truncation. One complete hostcall request is written with `pwrite` at offset
zero, then its framed reply is read with `pread` at offset zero (later chunks
may use their reply offset). Each run allows 64 calls. The existing dispatcher
checks the verified manifest grants before any node handler runs. Bad guest
pointers fail with FreeBSD `EFAULT` (14) before a callback; malformed frames
fail without a hostcall. `chain.read` uses the same live read-only node table
as resident plugins, including a second tip check after a historical read.
State/event writes and wallet authority are never supplied.

The reply adds `arch`, `interface_version`, `stop`, `stop_error`, `instret`,
`work`, `syscalls`, `memory_bytes`, and `hostcalls`. A budget stop is reported
as a typed run result, never as a host crash or an unconfined fallback.
<!-- claim: file-present contexts/commons/modules/plugin/src/plugin_rvuser.c -->

Proof: `make t-fast-exact ONLY=plugin_host_handlers,plugin_call,rvuser` covers
live granted reads, denied capabilities, bad pointers, signed execution, and
RV64 loader and budget behavior.

## Distributing a plugin over the package swarm

`plugin publish` verifies the required packed members (`NAME`,
`NAME.plugin.json`, `NAME.plugin.sig`, `LICENSE`) and admits the flat directory
as one content.v2 root in the datadir package store, then pins that root.
Optional inert regular files, including `NAME.c` and `cases.json` from
`lab promote --include-source`, travel in the same package; there is no second
plugin package format. It also writes a flat `z23-plugin-admission` member so a
replica that holds the chunks can host the set. It does not install the plugin
and does not switch `current`. With `announce` set, an unreachable overlay
leaves the pin in place and the reply is `PLUGIN_ANNOUNCE_INCOMPLETE`.

`plugin fetch` downloads that root, checks the tree out, and verifies the
signature. It never installs, switches, or runs. The receiver installs only
after listing the publisher key and running `plugin install` on the checked-out
manifest. Attestation is the same: it records a claim and does not activate.

```sh
z23 plugin publish --dir=./dist --datadir=/tmp/plugin-swap
z23 plugin fetch --root=<64-hex> --dir=./received --datadir=/tmp/plugin-swap
z23 plugin publisher "$publisher_public_key"
z23 plugin install ./received/NAME.plugin.json
```

`fetch` refuses by name, including `PLUGIN_FETCH_BAD_ROOT`,
`PLUGIN_FETCH_NO_STORE`, `PLUGIN_FETCH_SLOTS_FULL` (the fetch table is full),
`PLUGIN_FETCH_RECORD_IO` (the downloads path cannot persist, and no partial
record is kept), `PLUGIN_FETCH_REFUSED`, `PLUGIN_PROVIDER_DISCOVERY_FAILED`
(no provider routed the root), `PLUGIN_FETCH_INCOMPLETE`,
`PLUGIN_FETCH_CORRUPT` (a bad chunk was quarantined; run fetch again to
repair), `PLUGIN_FETCH_DESTINATION`, `PLUGIN_FETCH_LAYOUT`, and the `PLUGIN_*`
signature and hash codes. `publish` refuses `PLUGIN_PUBLISH_LAYOUT`,
`PLUGIN_PUBLISH_LICENSE`, `PLUGIN_PUBLISH_NO_STORE`, `PLUGIN_PUBLISH_STORE`,
and the `PLUGIN_*` verification codes.

On a running node, `z23 plugin fetch_remote --root=<64hex> --name=upper --wait=60`
asks that node to fetch from its peers and install a new generation. Unlike
`plugin fetch`, it does install. It never switches `current` and never runs
the plugin. A dist image over 48 MiB is still `PLUGIN_DIST_TOO_LARGE`, and an
unpinned publisher key on that install path is `PLUGIN_DIST_PUBLISHER_UNPINNED`.
That remote installer accepts exactly the four packed members `LICENSE`, `NAME`,
`NAME.plugin.json` and `NAME.plugin.sig`. A pack carrying `NAME.c` and
`cases.json` for reproduction uses the inert `plugin fetch` path: a one-shot
request persists a resumable record, a hosting node downloads it, and a
stopped-node fetch verifies and checks it out. `PLUGIN_DIST_SHAPE` on the remote
installer is this layout boundary, not publisher authority or a transport failure.
<!-- claim: symbol-present PLUGIN_DIST_ERR_SHAPE contexts/commons/modules/plugin/src/plugin_dist.c # the remote installer keeps the exact four-member shape -->
The release-envelope relay (a chunk-only copy with no admission member) stays
refused and is covered by `make t-fast ONLY=plugin_dist`. See
[PLUGIN_P2P_DIST_2026-10-20.md](https://github.com/z23c/z23/blob/75b6366834ef81efc79215da8607e754160266d2/docs/experiments/PLUGIN_P2P_DIST_2026-10-20.md).

## Publish a plugin to the Z23 swarm

For the application journey see [PLUGIN_APPS.md](../commons/PLUGIN_APPS.md#try-change-and-share-an-app).
Publishing pins the package without installing it. Inert fetch does not
install or run; the receiving owner pins the publisher and separately installs
and switches. The four-member `fetch_remote` route installs but never switches
or runs. Use the package commands above, not the reward-address `zcode publish`
path. Pass key paths, never key bytes, and do not open a live node datadir
from a second process.
### Reproduce a fetched one-shot plugin

For a reproducible capability, use `lab promote` instead of `plugin pack` in
step 2 and opt in to carrying the source and cases. Add the real license text
required by the existing publish gate, then use the same publish and fetch
steps above:

```sh
z23 lab promote hello.c --cases=cases.json --name=hello --version=1.0.0 \
    --key=./publisher.key --dir=./dist --include-source
cp ./LICENSE ./dist/LICENSE
```

On the receiver, before pinning the publisher or installing, create a distinct
builder key and run the real reproduction command. `out` must name an absent
directory so an old pack or attestation cannot be reused:

```sh
z23 plugin keygen ./builder.key       # prints a different builder public_key
z23 plugin reproduce --dir=./received --source-root=<root> \
    --key=./builder.key --out=./reproduced --toolchain=gcc-14-linux-x86_64
printf '%s\n' '<64-hex-builder-public-key>' > ./builders.pin
chmod 0600 ./builders.pin
z23 plugin attest_verify ./received/hello.plugin.json \
    --attestations=./reproduced --builders=./builders.pin --threshold=1 \
    --source-root=<root>
```

`plugin reproduce` verifies the fetched signature and image without granting
publisher trust, rebuilds through `lab promote`, and requires both the
executable SHA3-512 and signed-manifest generation to match. Only then does it
write the receiver builder's ordinary attestation. The toolchain label is
recorded in that attestation; the reply's `release_command` reports the actual
compiler invocation. The result explicitly reports `installed:false`,
`activated:false` and `physical_independence_attested:false`. Install and
switch remain the separate receiving-owner steps above, and rollback still
preserves plugin state.

The command also re-derives the content.v2 root from every fetched member;
`source-root` must equal it, otherwise `PLUGIN_REPRODUCE_ROOT_MISMATCH` stops
the journey before compilation. A version-marked `compiler-name.txt` preserves
the source basename used by the original compiler when it differs from NAME.c;
its value must be a single normalized .c basename, not a path or option.
Unmarked files of that name remain inert, and legacy aligned packages need no
descriptor. Missing `NAME.c` or `cases.json` refuses
`PLUGIN_REPRODUCE_INPUT`; an existing `out` refuses
`PLUGIN_REPRODUCE_OUTPUT`; a resident interface refuses
`PLUGIN_REPRODUCE_INTERFACE`. A rebuilt image that differs refuses
`PLUGIN_REPRODUCE_HASH_MISMATCH`, while equal image bytes under different
signed metadata refuse `PLUGIN_REPRODUCE_GENERATION_MISMATCH`. Divergent packs
are retained for inspection but receive no attestation. Mismatch replies carry
full expected and actual image and generation values in structured fields. A
partial output is reported as mutated and names fresh-output recovery. A
corrupt fetched image is refused earlier as `PLUGIN_EXE_HASH`. Other plugins without the
opt-in source and cases cannot use this command; this is not a generic source
reproduction API. The test proves the journey between isolated in-process
stores and swarm engines, not two physical hosts or authenticated live
network transport.

<!-- claim: symbol-present zcl_native_handle_plugin_reproduce tools/command/native_plugin_attest_command.c # production rebuild, compare and attestation -->
<!-- claim: symbol-present pj_t_reproduce tests/harness/src/test_plugin_journey.c # peer journey, refusal and corruption proof -->

The `app-journey-live` fixture exercises source-bearing plugin reproduction,
owner pinning and a replica restart on isolated regtest nodes. It is not proof
of independent physical hosts or production availability. The source-bearing
path uses inert `plugin fetch`, not the four-member `plugin fetch_remote`
installer. A blocked download record is refused without retaining a checkout.

The fixture's pin and recovered-store observations demonstrate possession after
restart and later peer retrieval, not a signed storage acknowledgment,
continuous presence, future availability or physical independence. A pin has
no TTL and remains subject to retained manifest and CAS bytes. Use the
resident owner for pin plan and commit rather than opening its live datadir
from a second process. Use a fresh fixture publisher key, never a real wallet,
node identity or release key. `APPJ_KEEP=1` retains fixture logs.

<!-- claim: symbol-present aj_plugin_replica tools/app_journey_live.c # fixture replica restart and retrieval -->
<!-- claim: symbol-present zcode.package.pin engine/composition/commands/zcode.def # owner pin plan and commit -->
<!-- claim: symbol-present zw_pin_via_resident tools/command/native_zcode_swarm_command.c # implicit datadir routes pin to resident owner -->
## Showing installed plugins in mesh status

Off by default. With `-meshstatusplugins`, the signed capsule that `z23 ops
mesh status` returns carries a `plugins` block: for up to 8 installed plugins,
the name and the first 16 hex characters of the `current` and `last-good`
generation ids, read from `~/.z23/plugins` and refreshed at most once a minute
in the background (before the first read the block says `available=false`,
`reason=not_yet_read`). When on, every paired machine, not only your own, that
sends a status request receives those names and prefixes, and may store them
in its `node.db`. Nothing can be installed, switched or run through it.

## Finding plugins: the signed index

No central registry says which plugins exist. A publisher signs a small index
entry for each plugin generation; anyone can collect entries into a directory
and search it. The index is a claim about where to look, never an install:
`z23 plugin search` fetches, installs and runs nothing, and a `pinned` mark
only says the publisher key is in a key file you chose.

```sh
z23 plugin index_add --root=<64-hex package root> \
    --manifest=./dist/hello.plugin.json --key=./publisher.key --index=./plugin-index
z23 plugin search --name=hello --cap=clock --index=./plugin-index \
    --publishers=$HOME/.z23/plugins/publisher_keys
```

`index_add` first verifies `hello.plugin.json` and `hello.plugin.sig` under the
signing key itself, so an entry never vouches for a plugin its own key did not
sign. `--root` is the package root of the published plugin (a root carrying
`NAME`, `NAME.plugin.json`, `NAME.plugin.sig` and `LICENSE`).

### Entry

One file per entry, named `<SHA3-512 of its bytes>.plugin-index.json`, at most
2048 bytes, canonical and byte-exact (one line, LF-terminated):

```json
{"schema":"z23.plugin.index.v1","name":"hello","version":"1.0.0","interface_version":2,"capabilities":["clock"],"root":"<64 hex>","publisher":"<64 hex>","timestamp":1760000000,"signature":"<128 hex>"}
```

The signature is Ed25519 by the publisher key over the 64-byte SHA3-512 of the
bytes `z23.plugin.index.v1`, one NUL byte, and the entry text up to and
including the timestamp value. The parser accepts an entry only if encoding the
parsed fields reproduces the input bytes, so unknown, repeated or reordered
keys, whitespace, escapes and upper-case hex are all malformed.

### Search rules

- Every entry is verified against its own publisher key; a failure is listed
  under `refused` with `PLUGIN_INDEX_MALFORMED` or `PLUGIN_INDEX_BAD_SIGNATURE`,
  never as a result.
- Byte-identical copies are folded (`duplicates`).
- Per (publisher, plugin name) the highest version wins; versions compare
  numerically per digit run, not as full SemVer. Entries are read in timestamp
  order. A lower version after a higher one is refused as
  `PLUGIN_INDEX_ROLLBACK`; the same version with a different root, interface or
  capabilities is refused as `PLUGIN_INDEX_EQUIVOCATION` and the first one seen
  stays. `index_add` applies the same two refusals against the directory.
- `publisher_status` is `pinned` when the publisher key is listed in the
  `--publishers` file (same format and permissions as `publisher_keys`; an
  empty file pins nothing), otherwise `unpinned`. An unreadable, insecure or
  malformed key file is refused (`PLUGIN_INDEX_PINS`), not read as empty.

### Carrying the index over the fleet

The index directory is a flat set of small, content-named, individually signed
files plus (for a package root) a `LICENSE`, so it needs no new transport: it
is an ordinary package root. A node that wants to share an index builds that
directory into a package with the existing `zcode` flow (see
[C23_COMMONS_QUICKSTART.md](../commons/C23_COMMONS_QUICKSTART.md): `zcode
create`, then `zcode network publish` of a `zclassic23.package` POINTER and a
PROVIDER record), and a peer fetches that root with `zcode package fetch` and
points `--index` at the checkout. Peers can merge several fetched directories
by copying files, because duplicates fold and every entry verifies itself.
Not done here: the POINTER publish gate asks for local reproduction evidence,
so whether a data-only root passes it, and a well-known index name so a node can
find other nodes' indexes, are separate steps. Local `index_add` and `search`
need none of them.
Both leaves are never-remote.

## Refusal codes

Every refusal carries `error.code` and `error.next_action`.

| Code | Meaning |
| --- | --- |
| `PLUGIN_ARGUMENT` | Missing or malformed argument, or `HOME` is not absolute. |
| `PLUGIN_NO_KEYS` | `publisher_keys` is absent or names no key. |
| `PLUGIN_KEYS_MALFORMED` | A `publisher_keys` line is not 64 hex characters. |
| `PLUGIN_MANIFEST_MISSING` | The manifest file does not exist. |
| `PLUGIN_MANIFEST_INVALID` | Not JSON, wrong schema, or a field outside its rules. |
| `PLUGIN_MANIFEST_DUPLICATE_KEY` | A manifest key appears twice. |
| `PLUGIN_MANIFEST_UNKNOWN_KEY` | A manifest key is not in the schema. |
| `PLUGIN_SIG_MISSING` | The signature file does not exist. |
| `PLUGIN_SIG_INVALID` | Signature file is malformed or has unknown or repeated keys. |
| `PLUGIN_SIG_ALG` | `sig_alg` is not `ed25519`. |
| `PLUGIN_KEY_UNKNOWN` | The signing key is not in `publisher_keys`. |
| `PLUGIN_SIG_BAD` | The signature does not verify for the manifest bytes. |
| `PLUGIN_EXE_MISSING` | The executable does not exist. |
| `PLUGIN_EXE_HASH` | The executable's SHA3-512 differs from the manifest. |
| `PLUGIN_NOT_INSTALLED` | No plugin of that name is stored. |
| `PLUGIN_NO_GENERATION` | The named generation is not stored. |
| `PLUGIN_NO_LAST_GOOD` | No `switch` has recorded a last-good generation. |
| `PLUGIN_KEYS_INSECURE` | `publisher_keys` or the store has a wrong owner, is group or world writable, or contains a symbolic link or non-regular file. |
| `PLUGIN_KEY_MISSING` | `pack` was given a key file that does not exist. |
| `PLUGIN_KEY_INSECURE` | The key file is not a regular private file owned by you, is a link/reparse point, or its required Windows parent/ACL is not private. |
| `PLUGIN_KEY_MALFORMED` | The key file is not exactly 32 bytes. |
| `PLUGIN_KEY_EXISTS` | `keygen` never overwrites an existing path. |
| `PLUGIN_IO` | A file operation failed; check permissions and free space. |
| `PLUGIN_INTERFACE` | `plugin run` was given interface 2 or 3, or `plugin call` interface 1. |
| `PLUGIN_RUN_ARGUMENT` | `run` was given no valid plugin name. |
| `PLUGIN_RUN_PLATFORM` | Resident or native one-shot execution was requested off Linux. |
| `PLUGIN_RUN_CAPABILITY` | The manifest grants a capability that has no descriptor yet. |
| `PLUGIN_RUN_SPAWN` | The kernel refused the confined start (Landlock or seccomp unavailable). |
| `PLUGIN_RUN_SANDBOX` | The kernel lacks Landlock ABI 3 or seccomp; plugins are not started unconfined. |
| `PLUGIN_RUN_FAILED` | Supervision ended; the evidence line says why. |


## Builder attestations

A publisher signature binds an executable to a publisher key. An attestation
is a builder-key-signed claim linking an executable digest to a declared source
package root and toolchain. Verification checks pinned builder signatures and
matching image and source claims; it does not establish that compilation occurred
or that the builders are independent. `plugin attest` and `plugin attest_verify` are owner-only
and never remote. The optional activation policy below uses the same verifier;
install and fetch do not activate a generation.

```sh
z23 plugin attest ./build/hello --name=hello --version=1.0.0 \
    --source-root=<64 hex source package root> --toolchain=gcc-14-linux-x86_64 \
    --key=./builder.key --dir=./attest
z23 plugin attest_verify ./dist/hello.plugin.json --attestations=./attest \
    --builders=./builders.pin --threshold=2
```

`attest` hashes the image you built (SHA3-512) and writes
`NAME-<first 16 hex of the builder key>.attest.json`: one canonical line

```json
{"schema":"z23.plugin.attest.v1","name":"hello","version":"1.0.0","source_root":"<64 hex>","toolchain":"gcc-14-linux-x86_64","image_sha3_512":"<128 hex>","builder_key":"<64 hex>","signature":"<128 hex>"}
```

The builder key file is the same 32-byte Ed25519 seed as a publisher key. The
signature covers SHA3-512 of the domain tag `z23.plugin.attest.v1`, a NUL and
every record byte before `,"signature"`. There is no timestamp, so equal
inputs give byte-identical files. The parser accepts exactly the bytes the
encoder writes and refuses everything else (`PLUGIN_ATTEST_MALFORMED`).
Toolchains are not compared across builders; `toolchains` in the reply counts
the distinct ones, because the same bytes from different toolchains is the
stronger claim. The record is Ed25519 only: the ZRS1 hybrid container signs a
release document, not an arbitrary prefix, and does not compose here.

`builders.pin` is a trust root, read like `publisher_keys`: owner-only, one
64-character lowercase hex public key per line, `#` comments, a repeated key
counts once. `attest_verify` accepts only when at least `threshold` distinct
pinned builder keys attest the manifest's `sha3_512` for one source root
(`--source-root` names it; otherwise the first record does). Use one
attestation directory per plugin version. It checks attestations, not the
publisher signature; `install` still does that. Every record is checked in
sorted file order; the first bad one refuses the whole directory:

| Code | Meaning |
| --- | --- |
| `PLUGIN_ATTEST_THRESHOLD_INVALID` | The threshold is below 1. |
| `PLUGIN_ATTEST_THRESHOLD_EXCEEDS_PINS` | The threshold is above the distinct pinned builders. |
| `PLUGIN_ATTEST_MALFORMED` | A record is not the canonical encoding, or a `*.attest.json` file name is 256 bytes or more (refused, never skipped). |
| `PLUGIN_ATTEST_IO` | The attestation directory could not be read completely; a read error partway never counts as a shorter directory. |
| `PLUGIN_ATTEST_SIG_BAD` | A record's signature does not verify under its builder key. |
| `PLUGIN_ATTEST_SUBJECT_MISMATCH` | A record names another plugin name or version. |
| `PLUGIN_ATTEST_BUILDER_UNPINNED` | A record's builder key is not in the pin file. |
| `PLUGIN_ATTEST_DUPLICATE_BUILDER` | Two records carry the same builder key. |
| `PLUGIN_ATTEST_HASH_MISMATCH` | A record's image hash is not the manifest's `sha3_512`. |
| `PLUGIN_ATTEST_SOURCE_ROOT_MISMATCH` | Records, or `--source-root`, name different source roots. |
| `PLUGIN_ATTEST_BELOW_THRESHOLD` | Fewer distinct pinned builders attest than the threshold. |
| `PLUGIN_ATTEST_PINS_MALFORMED` | The pin file has a line that is not a 64 hex key, or over 256 keys. |

A missing or group-writable pin file, an unreadable manifest or key and the
like keep the store's own `PLUGIN_*` code. The library entry is
`plugin_attest_verify_dir` in `plugin/plugin_attest.h`.

## Builder quorum before activation

An owner can require builder attestations before switching or rolling back a
plugin by creating `~/.z23/plugins/attest.policy`:

```text
threshold=2
builders=builders.pin
```

The file contains these two settings and optional `#` comment lines. A relative
builders path is resolved beside the policy. The policy and pin file must be
owned by the current user and must not be group- or world-writable. Without a
policy, activation retains its existing behavior. A malformed or unsafe policy
refuses activation with `PLUGIN_ATTEST_POLICY_INVALID`.

Add signed records for a plugin before activation:

```sh
z23 plugin attest_add hello ./builder-one.attest.json ./builder-two.attest.json
```

The command checks each record's schema and signature and stores it under the
plugin's `attestations` directory. Adding a record does not grant trust: the
activation check still requires distinct pinned builders and matching claims.
The verifier checks every record in the directory, including its image hash;
replace records for a different generation before switching or rolling back.
An attestation refusal leaves the current generation unchanged and returns
`PLUGIN_SWITCH_UNATTESTED` with the underlying `PLUGIN_ATTEST_*` reason and a
next action. The verifier's refusal codes are listed above.

## Tests

```sh
make CC=gcc-14 t-fast-exact ONLY=plugin_store
make CC=gcc-14 t-fast-exact ONLY=plugin_run
make CC=gcc-14 t-fast-exact ONLY=plugin_call
make CC=gcc-14 t-fast-exact ONLY=plugin_attest
make CC=gcc-14 t-fast-exact ONLY=plugin_dist
```
