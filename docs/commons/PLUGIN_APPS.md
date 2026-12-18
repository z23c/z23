<!-- Copyright 2026 Rhett Creighton - Apache License 2.0 -->

# Plan: every z23 app becomes a plugin

Try, change and share a C23 app with Z23's pre-v1 Personal Compute Network.
Start with Sky Combat. Build your own copy, choose the version you keep, and
share that version when you're ready. C23 Commons provides the foundation
for sharing source packages.

The October 20, 2026 owner directive sets the direction for making Z23 apps
and features available through plugins. This guide covers what works today
and the host APIs that still need work. See [`dev/PLUGINS.md`](../dev/PLUGINS.md)
for the plugin mechanics.

## Try, change and share an app

Use the release installer's `--apps` mode when installing Z23 for apps:

```sh
bash install_z23.sh --apps --source=/absolute/path/to/app-release
```

For a remote release, pass its URL and `--manifest-sha256=<independently obtained digest>`.
This mode requires an app-capable release, verifies its complete manifest,
and installs without creating or starting a node service. It prints the
command to open Sky Combat. A Linux app release also carries the verified
desktop, icon and file-type assets: installation adds **Sky Combat** to your
applications menu and registers **Open With Z23** for shared files when
`update-mime-database` is available, preserving your default application. If
`update-desktop-database` is missing, the installer merges its handler into the
per-user MIME cache while preserving existing associations. No source checkout
is needed. If desktop registration
is unavailable, use the Receive command below; the installer reports that
fallback rather than claiming registration succeeded.

<!-- claim: symbol-present install_app_desktop tools/scripts/install_z23.sh # verified per-user app desktop registration -->
<!-- claim: symbol-present BOOTSTRAP_APPS tools/install/z23_bootstrap.c # native bootstrap forwards explicit app-only installation -->

Start with an app-capable Z23 installation, a local desktop and an available compiler (host or bundled kit), and
an AI assistant connected to Z23 through MCP. `z23 app list --datadir="$HOME/.local/share/z23-app-data"` shows available
apps and kept choices; `z23 app open skycombat --datadir="$HOME/.local/share/z23-app-data"` opens Sky Combat when it is
installed.

These examples use a persistent app-data directory under your home directory,
separate from node data. Configure your assistant's Z23 connection to use the
same app-data directory so it can find your copies and kept versions. Your
friend uses the same example path under their own home directory.

In **My Apps → Change with your AI**, a received copy may first need your
approval to prepare a personal draft and local publishing identity. This saves
a metadata successor before customization; your previous kept app remains
selected and runnable. Cancel stops the handoff. Copies already in your own
publishing namespace need no extra preparation.

Open **My Apps**, select your saved app, and choose **Change with your AI**
(or **Change → Change with your AI** when unkept changes are present). Press
**C** to copy the setup, keep the window open while pasting it into your
assistant, and use its literal command and arguments for the local MCP server.
The copied setup identifies both the kept `version` and editable
`source_version`. Your assistant passes `name`, `expected_revision` and
`source_version` to `app.customize` and `app.edit`; source reads and edit plans
bind the authorized copy and both identities. After editing, build and preview
the draft, explicitly Keep it, then Share that exact kept version. Sharing does
not rewrite the approved source to prepare a new namespace.

### Connect your assistant once

In your assistant's local MCP server settings, add a **stdio** server with
the installed `z23` executable as the command. Use these arguments:

```text
mcp
serve
--datadir=/absolute/path/to/your/home/.local/share/z23-app-data
```

Replace the example with your actual absolute home path. Settings that pass
arguments directly do not expand shell expressions such as `$HOME` or `~`.
If the assistant cannot find `z23`, use the executable's absolute path as
the command. This app workflow needs no Z23 source checkout; leave
`--checkout` unset. Run the assistant in your desktop session so the native
confirmation and preview windows can appear.

Reconnect the server, then ask: “Use Z23's `apps_list` tool to show my
installed apps.” Check that Sky Combat is installed before continuing. If
the tool is missing, check the server's connection log and executable path;
if the app is not installed, use an app-capable installation. The
[MCP reference](../agent/AGENT_API.md#local-mcp-adapter) describes the adapter.

<!-- claim: symbol-present parse_option tools/mcp/mcp_serve.c # local stdio datadir option -->
<!-- claim: symbol-present apps_list tools/mcp/mcp_serve.c # installed app connection check -->

### Make a change and share it

For a fresh Sky Combat installation, ask your assistant to use `apps_adopt`
with `name: "skycombat"`. Review **Make my copy**, then choose **Build and
preview** and explicitly **Keep this version**. The assistant can continue
from that kept-copy receipt; reconnect using fresh copied setup if the receipt
is missing or stale.

Ask for a small change. After the assistant saves the draft, select the kept
copy in My Apps and choose **Change → Review unkept changes**. Review the exact
draft, choose **Build and preview**, and explicitly **Keep this version** when
you want to keep it. The assistant supplies the change; Z23 provides the source
and build tools.

To send that kept version, choose **Share this version → Create share file**
in My Apps. Review the version and publisher, confirm the share, and send the
resulting `.z23share` file to your friend. This does not require an assistant
for sharing, and the sender can close Z23 after creating the file.

Your friend can use **Open With Z23** or run
`z23 app receive --file=/absolute/path/app.z23share --datadir="$HOME/.local/share/z23-app-data" --preview` and review the
publisher and destination. After receiving, they separately choose **Build and
preview**, then **Keep this version**. Their kept copy can reopen offline from
My Apps. The friend needs the app installation and a desktop, but no assistant,
Z23 account or node service.

To share a link from My Apps, select your kept app and choose **Share this
version → Share a link**. Review the displayed saved version, package, publisher
and release, then explicitly choose **Share link**. When the sharing window
says it is available, choose **Copy link** and send it to your friend. Keep
that window open while they receive it; the link is available for up to 24
hours and stops when you close or stop sharing. Anyone with the link can
receive that version while it is available.

Your friend opens My Apps with their own app profile, chooses **More options →
Discover apps → Open a shared app**, pastes the link and chooses **Open**. They review the
verified offer and publisher, then separately confirm **Receive**. Receiving
does not build or run the app: **Build and preview** and **Keep this version**
are separate choices. The link flow does not require signup or a configured
node; public board publication and ongoing hosting are separate choices.
Opening and sharing app links explicitly refuse on Windows.

<!-- claim: symbol-present app_host_flow tools/command/native_app_host_flow.c # consent and bounded link hosting -->
<!-- claim: symbol-present app_network_open_link tools/command/native_app_network_controller.c # explicit link receive flow -->
<!-- claim: symbol-present al_setup_identity tools/command/native_app_library_command.c # copied AI setup binds saved and source identities -->

The detailed command contracts and current distribution limitations are below.

If you received a copy without keeping a version, reopen **My Apps** with
the same data directory. Choose **Received copies** when it appears, or use
**More options → Discover apps → Review received copies**. Choose **Review
original**, then **Build and preview** and **Keep this version**.
Recovery previews the original received snapshot; it does not substitute
newer local edits. Already-kept versions remain in **My apps**.

<!-- claim: symbol-present al_recovered_start tools/command/native_app_library_command.c # resume an unkept received copy through My Apps -->

### Discover and help share an original

To browse public offers, run a node with package hosting enabled and use its
data directory for My Apps. See [Joining the software commons](../node/JOIN.md#2-joining-the-c23-software-commons--z23-join)
for node setup. Open My Apps with `z23 app library --datadir=/absolute/path/to/node-data`,
then choose **More options → Discover apps → Browse offers**, select an offer, and review its
publisher and package before choosing Receive. Once received, **Build and
preview** and **Keep this version** are separate choices. A matching-build
count, when available, describes signing keys in the local snapshot; it does
not prove independent people or that the reported builds ran.

After a successful Receive, at **Help share this original app?**, choose
**Help share** or **Not now**. Helping stores the original files and uses disk space and
bandwidth to serve them while your node runs. The node renews its offer while
hosting is enabled; public discovery waits for a ready endpoint, and reaching
other peers is not guaranteed. Receiving or keeping the copy does not itself
require you to accept this hosting choice.

You can decide later: open **My Apps**, select the kept received app, choose
**Share this version → More sharing options → Help share original**, and review the original app and
publisher before confirming. This offers the original signed release, even if
you have since changed and kept your own version. To share your edits, use the
separate **Create share file** or **More sharing options → Publish publicly** choice for that kept
version.

To manage an existing original-hosting choice, open **My Apps → Hosting**,
select the entry, and review **Stop hosting** or **Resume hosting**. Stop
ends future renewals but leaves the carrier pinned; existing offers can remain
until they expire. Resume verifies the pinned carrier before publishing again.
If an operation's outcome is unconfirmed, inspect its status before retrying.

<!-- claim: symbol-present ad_review tools/command/native_app_discover.c # selected public offer uses the received-copy review flow -->
<!-- claim: symbol-present app_host_original_run tools/command/native_app_host_browser.c # later original hosting is an explicit owner choice -->
<!-- claim: symbol-present hb_show tools/command/native_app_host_browser.c # hosting review offers stop or resume -->

App storage can live in a home directory containing spaces. Builds use private
temporary source and a temporary alias to the existing build directory when
needed; saved copies, images and receipts stay in the app-data directory.
If you explicitly configure `TMPDIR`, its path and canonical path must contain only
letters, digits, `/`, `.`, `_` or `-`. An unsupported temporary path produces
an explanatory error; Z23 does not silently choose another storage location.

<!-- claim: symbol-present zab_work_alias tools/command/native_app_build_command.c # private workspace preserves persistent app build storage -->

<!-- claim: symbol-present app_installed_copy_run tools/command/native_app_installed_copy.c # installed source native personal-copy consent -->
<!-- claim: symbol-present zcl_native_handle_app_share tools/command/native_app_share_command.c # exact kept-version file sharing -->
<!-- claim: symbol-present zcl_native_handle_app_receive tools/command/native_app_receive_command.c # local receipt with separate preview choices -->

## 1. What a plugin is today

A plugin is a static executable under the signed plugin store. Installation verifies the publisher signature and executable digest. Interface 1 runs as a supervised resident process; interface 2 runs once through the confined lab runner, whose declared capabilities grant no additional authority. On Linux resident plugins can make bounded, capability-checked calls to handlers supplied by their supervisor. A node-handler constructor provides chain tip, header-by-height and log handlers, but the local `plugin run` command does not attach it. Wallet requests remain refused. Network, process-spawn and UI descriptors are unavailable and refused by the resident runner. See [`PLUGINS.md`](../dev/PLUGINS.md), `contexts/commons/modules/plugin/src/plugin_run_control.c`, `plugin_run_spawn.c`, and `engine/services/src/plugin_host_handlers.c`.

## 2. App table

Plugin path is one of three things: **now** (possible with the current host), **needs API N** (the numbered gap in section 3), or **in-tree behind a facade** (the custody or consensus part stays in the node and a plugin reaches it through a narrow call). Evidence column cites file and line in the current tree.

| app | path | today | plugin path | blocker | evidence |
| --- | --- | --- | --- | --- | --- |
| skycombat | `apps/skycombat/` | separate C23 program, no `app.def`; a source package through `zcode-package.json` (section 4a) | needs API 2 for the game window; headless simulation could use interface 2 | no `ui.panel` descriptor | `apps/AGENTS.md:5`; [PLUGINS.md](../dev/PLUGINS.md#running-a-plugin); `apps/skycombat/zcode-package.json` |
| zcl-ledger | `apps/zcl-ledger/` | separate host over Linux `hidraw` | **in-tree behind a facade**: signing and custody stay out of plugins; the host remains a separate binary | custody rule; no wallet broker (API 6); no device descriptor | `apps/zcl-ledger/README.md:5`; `apps/AGENTS.md:11`; `engine/modules/framework/include/zclassic23/app.h:127` |
| z23kernel | `apps/z23kernel/` | separate freestanding RV64 image that links no node code | not a plugin candidate: it is a boot image, so it stays separate | needs a non-Linux execution host (API 9) | `apps/z23kernel/README.md:5`; [PLUGINS.md](../dev/PLUGINS.md#permissions) |
| wallet | `contexts/wallet/` | linked into z23 (`PRODUCT_CONTEXTS`); custody-bearing | **in-tree behind a facade** through `wallet_request` | wallet broker (API 6); `make custody-check` | `Makefile:849`; `engine/modules/framework/include/zclassic23/app.h:127` |
| explorer | `contexts/explorer/` | linked into z23; controllers, models, views | needs API 3 (chain read) and API 5 (routes) | chain-read coverage beyond tip and header; route descriptor | `Makefile:849`; `app.h:105`; [PLUGINS.md](../dev/PLUGINS.md#running-a-plugin) |
| naming | `contexts/naming/` | linked into z23; ZDIR publishes on chain through OP_RETURN | ZDIR publication **in-tree behind a facade**; the ZNAM overlay needs API 4 and API 6 | consensus-bearing publication; no state or event descriptor | `contexts/naming/controllers/include/controllers/zdir_controller.h:3,20`; `contexts/naming/modules/znam/include/znam/znam.h:53-56` |
| market | `contexts/market/` | linked into z23; consensus branch id and genesis hash in use | consensus-bearing offer and settlement **in-tree behind a facade**; catalogue UI needs API 4 and API 6 | consensus parity; wallet broker | `contexts/market/controllers/include/controllers/yardsale_controller.h:103`; `contexts/market/controllers/src/file_market_offer_controller.c:235` |
| messaging | `contexts/messaging/` | linked into z23; board, wiki and messaging controllers (8 tracked files) | needs API 5 (routes and topics) | no topic descriptor; `p2p_publish` is in-tree only | `engine/modules/framework/include/zclassic23/app.h:124`; [PLUGINS.md](../dev/PLUGINS.md#running-a-plugin) |
| commons | `contexts/commons/` | linked into z23; the app host loads each `apps/<id>/app.def` at run time | **stays in-tree**: it is the host that loads plugins, and its apps are the rows below | none for the host itself | `engine/modules/framework/src/app_catalog.c:65` |
| blog | `contexts/commons/apps/blog/` | declarative `app.def`, no `ZCL_APP_SIM` | needs API 3, 4 and 5 | broader chain reads, state and event, routes and topics | `contexts/commons/apps/blog/app.def:3-18` |
| social | `contexts/commons/apps/social/` | declarative `app.def`; posts are signed events, not transactions | needs API 2 (`net.server` for the onion), 3, 4 and 5 | same as blog, plus `net.server` | `contexts/commons/apps/social/app.def:7-25`; `contexts/commons/apps/social/README.md:8-9` |
| yardsale | `contexts/commons/apps/yardsale/` | declarative `app.def` with `WALLET_REQUESTS` | listings and UI needs API 3, 4, 5 and 6; the ceremony and settlement **stay in-tree behind a facade** | wallet broker; consensus branch id | `contexts/commons/apps/yardsale/app.def:18`; `contexts/market/controllers/include/controllers/yardsale_controller.h:103` |

**Rule.** Wallet and zcl-ledger are custody-bearing. The consensus-bearing parts of naming and market stay in the node. Each reaches the plugin side only through `wallet_request` in `engine/modules/framework/include/zclassic23/app.h`, behind a facade the plugin cannot widen.

## 3. Host APIs needed, in order

The order is the order of work: each later item depends on the earlier ones. Shipped subsets are identified alongside remaining work.

1. **Host-call channel.** Resident plugins use the control socket for bounded host calls as well as supervision; `plugin_run_control.c` dispatches capability-checked frames and `test_plugin_run_hostcall.c` exercises a confined child. Interface 2 remains a one-shot lab call with no host-call channel; any expansion needs an explicit contract.
2. **`net.client`, `net.server`, `ui.panel` descriptors.** The resident runner refuses these unavailable capabilities in `contexts/commons/modules/plugin/src/plugin_run_spawn.c`.
3. **Chain read.** A `chain.read` handler constructor provides tip and header-by-height in `engine/services/src/plugin_host_handlers.c`; local `plugin run` does not attach it. Broader chain queries remain to be specified and wired for apps.
4. **State and event append.** Host-call methods are named in `contexts/commons/modules/plugin/include/plugin/plugin_hostcall.h`, but the node handler table in `engine/services/src/plugin_host_handlers.c` supplies no state or event handler.
5. **Routes and topics.** Apps declare `ZCL_APP_WEB_MOUNT` and `ZCL_APP_TOPIC` (`contexts/commons/apps/blog/app.def:17-18`). The plugin vocabulary has no route or topic capability ([PLUGINS.md](../dev/PLUGINS.md#manifest)).
6. **Wallet request broker.** The host table has `wallet_request` (`app.h:127`) and apps declare `WALLET_REQUESTS`. No plugin path exists, and custody review gates any change here.
7. **Enforcing service binder.** The service catalog is shadow-only: `ZCL_SERVICE_ENFORCEMENT_SHADOW` grants no runtime authority, and promotion "needs a real binder first" (`docs/commons/EXTENSION_POINTS.md` lines 74-80).
8. **Uninstall and stop.** `plugin uninstall` and `plugin stop` are shipped ([PLUGINS.md](../dev/PLUGINS.md#development-loop-plugin-dev)). Uninstall refuses `PLUGIN_BUSY` while a supervisor registration is live and `PLUGIN_UNINSTALL_ACTIVE` while the generation is current or last-good. Stop signals only the token-matched registration.
9. **Non-Linux execution.** `plugin run` and `plugin call` are Linux-only and refuse other hosts with `PLUGIN_RUN_PLATFORM` ([PLUGINS.md](../dev/PLUGINS.md#running-a-plugin)). The z23kernel image and any guest runtime need a host that is not Linux.

## 4. Distribution

The command catalog in `engine/composition/commands/plugin.def` and `plugin_attest.def` provides `plugin publish`, `plugin fetch`, `plugin fetch_remote`, `plugin reproduce`, `plugin attest`, and `plugin attest_verify`. `plugin publish` pins a packed directory and does not install it. `plugin fetch` checks the root out and verifies it, and never installs. Install happens only after the receiver pins the publisher key. With `lab promote --include-source`, the package also carries the exact C source and cases. `plugin reproduce` rebuilds those inputs through the real promote pipeline, requires the image and signed-manifest generation to match, and only then writes the receiver builder's attestation; it does not install or activate.

`tests/harness/src/test_plugin_journey.c` drives that path on Linux, including promote, transfer, the production reproduction command and its corruption refusals, call, the resident ping, and a replica fetch after the publisher disappears. `tests/harness/src/test_plugin_package.c` composes two-store transfer, pinned local fixture attestations, installation and a confined resident plugin chain-tip read against a node-backed fixture chain; `tests/harness/src/test_plugin_attest.c` covers attestation verification, including equivocation. These local fixtures demonstrate independent builder keys, not independent physical hosts or live network authentication. A reproduction command performs a local rebuild; its signed attestation remains a builder's claim to other observers, not proof of physical independence.

<!-- claim: symbol-present promote_export tools/command/native_lab_promote_command.c # opt-in source and cases travel with the pack -->
<!-- claim: symbol-present zcl_native_handle_plugin_reproduce tools/command/native_plugin_attest_command.c # production rebuild and exact comparison before attestation -->

### 4a. Fork, versions and share for source packages

Skycombat is the first app with this path. `apps/skycombat/zcode-package.json` and `LICENSE` make it an ordinary source package: `zcode package dev prepare` derives its content root, and the offline-signed release goes through `zcode package publish commit`. No second format or store is involved.

| step | command | what it reuses |
| --- | --- | --- |
| fork | `zcode package fork` `root,destination` | the verified `zcode package checkout`, then a ZVCS repository in the copy whose first commit records `zcode.fork:<parent release id>` |
| save | `zcode package version save` `dir` | one append-only ZVCS snapshot; a copy with no changes is refused |
| history | `zcode package version list` `dir` | the self-verifying ZVCS commit log, newest first, with the recorded parent |
| restore | `zcode package version restore` `dir,version` | a source-only ZVCS revert recorded as a new version; unsaved changes are refused |
| share | `zcode package share` `dir,publisher_pubkey` | the saved head is rebuilt in private scratch and prepared by `vcs_package_prepare`; the release envelope's `parent_root` is the forked release id; the offline signature goes through the local publication commit |
| lineage | `zcode commons lineage` `workspace,package_root,datadir` | lists the persisted releases of a package root with each parent release and parent package root |

Fork, save, restore and share run plan-first: a call without `confirm` returns a `plan_id`; the same call with that `plan_id` and `confirm:true` acts, so MCP `z23_run` drives them like any other plan-commit leaf. Share refuses unsaved changes, a saved head equal to the fork, a parent release not persisted in the datadir, and a copy whose recorded fork tree no longer prepares to the parent release's package root. The publisher secret never enters: share returns the signing digest, and the caller signs it offline.

`parent_root` names a release id, the same field the reward gate reads. That gate also requires the parent to share the publisher key and the sequence to increase by one, so a fork shared under a different key is not reward-eligible through lineage. Sharing grants no reward, install or execution authority. A forker under a new key also renames the package namespace in `zcode-package.json`, because the namespace is bound first-come to the original publisher's key. `tests/harness/src/test_zcode_package_fork.c` runs this journey on local fixtures and an isolated datadir.

## 5. Links

This page is linked from [`docs/README.md`](../README.md) and from [`docs/work/FORWARD_PLAN.md`](../work/FORWARD_PLAN.md).

<!-- claim: file-present docs/dev/PLUGINS.md # the plugin developer contract this plan summarises -->
<!-- claim: file-present engine/modules/framework/include/zclassic23/app.h # resident host table -->
<!-- claim: symbol-present wallet_request engine/modules/framework/include/zclassic23/app.h # the wallet broker call -->
<!-- claim: symbol-present chain_query engine/modules/framework/include/zclassic23/app.h # chain read -->
<!-- claim: file-present contexts/commons/apps/yardsale/app.def # declarative app -->
<!-- claim: file-present apps/zcl-ledger/README.md # separate custody-adjacent host -->
<!-- claim: symbol-present ZCL_SERVICE_ENFORCEMENT_SHADOW engine/composition/services/catalog.def # still shadow-only -->

<!-- claim: symbol-present pp_attested_host_journey tests/harness/src/test_plugin_package.c # local attested transfer and node-backed hostcall -->
<!-- claim: file-present apps/skycombat/zcode-package.json # skycombat source package declaration -->
<!-- claim: symbol-present zcl_native_handle_zcode_package_share tools/command/native_zcode_package_share_command.c # share with parent -->
<!-- claim: symbol-present test_zcode_package_fork tests/harness/src/test_zcode_package_fork.c # fork, versions and share journey -->

## Opening a desktop app or game today

Until the `ui.panel` descriptor exists, a desktop app or game such as Sky Combat, the airplane game, runs as its own process. The node's launcher starts it, not the plugin runner.

```bash
z23 app list --datadir="$HOME/.local/share/z23-app-data"  # launchable catalog entries and saved kept: routes
z23 app open skycombat --datadir="$HOME/.local/share/z23-app-data"  # also: sky, sky-combat, airplane
z23 discover search game   # finds app.open (also: airplane, skycombat)
```

- **Where launch commands come from.** Ordinary catalog names use the compiled-in table `tools/command/app_launch_catalog.def`, whose executables resolve beside the running `z23` binary (`make game` builds `build/bin/z23-skycombat` there), or the owner's `$XDG_CONFIG_HOME/z23/apps.tsv` (default `~/.config/z23/apps.tsv`). The reserved `kept:<id>` namespace instead uses an exact saved selection and needs no catalog entry. Selected saved versions use the verified image described below. A catalog row may also carry a compiled-in PREVIEW argv (`preview_argv`, `preview_file`) that `app build` prints as one pasteable run of the built image, capturing to `<datadir>/app_build/previews/<image sha3>.png` (outside the copy, so the run never creates an unsaved change); `app open` never takes it. Catalog launch arguments come from the compiled-in table or owner configuration; kept routes have no extra arguments and no raise signal. Packages, the network, the board, and the wiki cannot supply launch arguments.
- **List rows.** Catalog rows in `launchable` contain `id`, `aliases`, `kind`, `installed`, `raise`, `path`, and `running_pid`. Kept rows contain the full route as `id`, `source:"kept"`, `kind:"desktop"`, `raise:"unsupported"`, `validation:"required-on-open"`, and `ready_basis:"alive"`. These rows describe saved choices, not freshly verified executables or visible windows. Read-only enumeration refuses corrupt records or exceeded bounds rather than returning a partial kept list.
- **apps.tsv.** One app per line, tab-separated: `id`, `aliases` (comma-separated or `-`), absolute `executable`, `ready marker` (a log substring, or `-` for "still running after one second"), `raise` (`sigusr1` if the program brings its window to the front on `SIGUSR1`, else `-`), then up to eight fixed arguments. There is no shell and no variable expansion. The whole file is refused unless you own it and it is not group- or world-writable. Each executable must be an absolute path to a regular executable file that you or root own and that is not group- or world-writable. A path that does not exist yet is listed as not installed.
- **What catalog open does.** It resolves the name and requires a desktop session (on Linux, `DISPLAY` or `WAYLAND_DISPLAY`). It then looks for a running copy. A copy counts only if the pid record `~/.local/state/z23/apps/<id>.pid` still matches the live process's executable and start time, or, on Linux, if a process of yours runs the same executable. If a copy is running, open reports it (see Bring to front). Otherwise open starts the program with `posix_spawn` in a new session. Its stdin is `/dev/null`, its output goes to `~/.local/state/z23/apps/<id>.log`, and open waits up to 15 seconds for the ready marker.
- **Results (`zcl.app_open.v1`).** `opened` returns pid, ready_ms, executable, sha256 and log. The sha256 identifies the bytes on disk; it does not claim which source produced them. `already_open` returns the same pid and `raise`: `delivered`, `unsupported_by_app`, `no_handler` or `failed`. A refusal names its stage: `unknown_app` (lists the known names), `not_installed` (gives the build command), `no_desktop`, `config_refused`, `spawn_failed`, `exited_early` (exit code and log tail), or `not_ready` (the program is still running; its pid is given).
- **Bring to front.** An app declares raise support in its entry: `ZCL_APP_RAISE_SIGUSR1` in the compiled-in table, or `sigusr1` in the apps.tsv raise column. The launcher signals only an app that declares it, because the default action of `SIGUSR1` ends the process. On Linux the launcher also checks that the running copy really handles the signal. `raise` is `delivered` only when the launcher sent the signal. Sky Combat is marked unsupported until the game's own handler lands, so a second open returns `already_open` with the same pid and `raise: "unsupported_by_app"`. For a later handler: with the vendored RGFW backend, raylib `SetWindowFocused` works on X11 (once the window is viewable), macOS and Win32; on Wayland it does nothing, and Windows has no `SIGUSR1`.
- **Saved versions.** `app.open` can select an absolute `copy` and saved `version` using the `env_root`, `dependency_root`, `image_sha3`, and `record_id` returned by `app.build`. It verifies the saved tree and build record, pins the image, and preserves newer saved and unsaved edits. It requires `accept_execution:true` and an existing owner adoption or received-trust record for that copy. Local saves and restores retain that grant; foreign history invalidates it. The execution flag cannot create a grant. Selected previews start independently and return the exact version, image, process identity, and readiness result; a timeout retains those facts and the log in the error response.
- **Make my copy.** For installed Sky Combat, use `z23 app adopt --name=skycombat --datadir="$HOME/.local/share/z23-app-data"` or ask your assistant to call `apps_adopt` with `name:"skycombat"`. Z23 verifies the source supplied with the installed app before opening a native confirmation. Choosing Make my copy authorizes reconstructing that source, creating or reusing a private local publishing identity, signing and saving a local release, and making a personal copy. No network publication occurs. Cancel or no window creates neither a copy nor a key. The installation must carry the matching game and verified source assets; an older node-only installation is insufficient.
- **Adopt an exact release.** `app.adopt` also accepts an exact persisted `release_root` instead of `name`, with optional `datadir` for either form. This form shows the publisher, release, parent, changes and destination before confirmation. The decision covers a local publishing identity and personal package name. The original fork remains in history; `root_commit` identifies it and `version` identifies the personal saved version to build. This form does not sign or publish a release. The dedicated MCP `apps_adopt` tool can request either window, but cannot supply its decision. Building, previewing and keeping remain separate choices.
- **Existing personal copies.** The owner-only `app.personalize` operation takes `copy`, `datadir`, a saved `version` and `expected_head`. Its read-only plan shows the original name and proposed personal name, or explains that a local identity must first be created after confirmation. Confirming saves the metadata change as an ordinary successor while preserving working files and Keep. If the name already matches, it returns the existing saved version unchanged. Build and preview the returned version before keeping or sharing it. This operation does not sign or publish a release, and the generic MCP `z23_run` tool cannot approve it.
- **Receive a shared copy.** `app.receive` needs only an absolute `file` path. It uses the bound datadir and suggests a free copy name; optional absolute `datadir` and `destination` paths override those defaults. The native window displays the verified share's publisher, release, package and exact destination. First use creates private app storage only after confirmation, leaving the home directory's permissions unchanged. Unsafe default parents are refused; the destination is never silently changed after review. Confirmation grants permission for future requested builds and runs; receiving itself executes nothing. Cancel, unavailable presentation or a changed share plan records no trust. The MCP `apps_receive` tool requests this same window with `file` and optional path overrides; it cannot supply confirmation or trust settings. No account or node connection is required for local file receipt. The platform private-storage bootstrap accepts qualified Windows parents as well as POSIX parents. At the command level, `app.receive` still refuses Windows drive paths, and opening or sharing app links still explicitly refuses on Windows.
- **Keep a preview.** After a ready selected preview, pass its exact identity and `selection_revision` as `expected_revision` to the local CLI `app.keep`, with `accept_execution:true`. Through MCP, `apps_keep` requests a native owner window for that same identity; JSON cannot approve Keep, and `accept_execution:true` does not replace the window decision. Cancel or an unavailable window leaves the saved choice unchanged. The saved choice is checked against the existing copy grant and build record. Later name-only `app.open` rechecks and opens that choice; newer saved or unsaved source edits remain in place. A stale revision or unreadable kept choice is refused.
- **Open a share file on Linux.** Install an app-capable release with `--apps`, then choose Z23 from **Open With** on a `.z23share` file. The installed entry names the executable by absolute path, so it does not depend on the desktop's PATH. It uses the same app-data directory as the examples above. Registration uses `XDG_DATA_HOME` or the home directory's `.local/share` and requires `update-mime-database` from shared-mime-info. If `update-desktop-database` is unavailable, the installer merges its handler into the per-user MIME cache; your default application is preserved. The native Receive window verifies the file before confirmation. Opening it does not authorize building or running it: **Build and preview** and **Keep this version** remain separate choices. Closing a choice leaves the received copy available without keeping it. Older app releases without desktop assets can still use the Receive command directly. Developers running from a checkout may continue to use `make presentation-desktop-install` with `z23` on their desktop PATH.
- **Preview after Receive.** The local CLI accepts `z23 app receive --file=/absolute/app.z23share --datadir="$HOME/.local/share/z23-app-data" --preview`. After Receive succeeds, choose Build and preview to build its exact saved version, then choose Keep this version to add it to the app list. Closing either choice leaves the received copy available without keeping it. A later build or preview failure retains the Receive receipt and reports the continuation failure separately. The dedicated MCP `apps_receive` tool remains receive-only and refuses the preview option.
<!-- claim: symbol-present app_receive_flow_run tools/command/native_app_receive_flow.c # native receive continuation -->
- **Keep a received app without a catalog.** After explicitly building the received copy, preview its exact build identity under a name such as `kept:my-app`, then Keep that same name and identity. The whole route is at most 32 bytes; the nonempty suffix uses lowercase letters, digits and hyphens and starts with a letter or digit. Name-only open, source reads and edits resolve the saved selection before consulting any catalog. A missing or corrupt selection never falls back to a catalog executable, even if a catalog later supplies the same name. Launch uses no extra arguments, no raise signal, and survival after the settle interval as readiness—not proof of a visible window. Receiving alone neither Keeps, builds nor launches the copy.
- **Share the kept version.** `app.share` takes the exact kept app name and an absolute new `output` path. Its native dialog displays the saved version, package, publisher, release and destination before signing and creating a `.z23share` file. Newer saved and unsaved edits stay in place. Sharing requires the existing local identity created by personalizing a copy; preparing or cancelling this dialog creates no key and repairs no source objects. Existing output files are never overwritten. If publication succeeds but writing the file fails, the error includes the published release identity and output path so the caller can reconcile the result. The MCP `apps_share` tool requests the same dialog with only `name` and `output`; it cannot supply the owner's decision.
- **Personalize a kept copy with your AI.** The dedicated MCP `apps_personalize` tool takes only the kept `name` and its `expected_revision`. It opens a native window to review the exact saved version and approve a personal publishing identity and metadata successor. Cancel creates neither a key nor a successor. A changed kept choice, source head or key requires a fresh request. The result includes the exact saved version, copy and datadir for a separate build and preview; Keep and Share remain separate choices. The owner plan/confirm protocol above remains available, and generic `z23_run` cannot approve personalization.
<!-- claim: symbol-present app_personalize_view_run tools/command/native_app_personalize_view.c # kept version native personalization consent -->
- **Agents.** The MCP adapter (`z23 mcp serve`) exposes `apps_list`, `apps_open`, `apps_keep`, `apps_adopt`, `apps_receive`, `apps_personalize`, and `apps_share`, thin wrappers over the corresponding `app` commands. Grok, Claude Code and Codex start that same server; the setup is [the local MCP adapter](../agent/AGENT_API.md#local-mcp-adapter). `--checkout=auto` pins the working directory's git toplevel once. `apps_open` forwards the selected-version fields and enforces the same existing copy grant through the command. Generic `z23_run` refuses both `app.open` and `app.keep`; only `apps_keep` can request the native Keep window. Adoption, received trust and signing remain owner-only operations.
- **Proof.** `make t-fast-exact ONLY=app_launch` and `ONLY=mcp_serve_apps` need no display. `ONLY=app_launch_skycombat` builds the game and drives it on a private Xvfb display; it runs only on hosts that have Xvfb.

<!-- claim: file-present tools/command/app_launch_catalog.def # the compiled-in launch table -->
<!-- claim: symbol-present zcl_native_handle_app_adopt tools/command/native_app_adopt_command.c # native Make my copy confirmation -->
<!-- claim: symbol-present zcl_native_handle_app_personalize tools/command/native_app_personalize_command.c # owner-selected personal saved version -->
<!-- claim: symbol-present zcl_native_handle_app_receive tools/command/native_app_receive_command.c # native receipt of a shared copy -->
<!-- claim: symbol-present presentation-desktop-install Makefile # opt-in Linux share-file registration -->
<!-- claim: file-present platform/packaging/linux/org.zclassic.ZClassic23.xml # share-file MIME declaration -->
<!-- claim: symbol-present apps_receive tools/mcp/mcp_serve.c # dedicated MCP receive request -->
<!-- claim: symbol-present mcp_policy_app_open tools/mcp/mcp_policy.c # the apps_open allowance -->
<!-- claim: symbol-present app_keep_argument_keys tools/mcp/mcp_serve.c # Keep request excludes caller decisions -->
<!-- claim: symbol-present KEEP_NATIVE_CONFIRMATION_REQUIRED tools/mcp/mcp_policy.c # generic Keep cannot bypass native confirmation -->
<!-- claim: symbol-present app_selection_route_valid tools/command/app_selection.c # bounded reserved kept route grammar -->
<!-- claim: symbol-present app_selection_routes_load tools/command/app_selection.c # bounded read-only kept enumeration -->
<!-- claim: symbol-present app_list_kept tools/command/native_app_launch_command.c # kept list row fields -->
<!-- claim: symbol-present app_launch_kept_entry tools/command/native_app_launch_registry.c # fixed kept launch descriptor -->
<!-- claim: symbol-present as_kept_load tools/command/native_app_open_selected.c # absent kept selection refuses without fallback -->
<!-- claim: symbol-present zcl_native_handle_app_share tools/command/native_app_share_command.c # local owner confirmation for the exact kept version -->
<!-- claim: symbol-present apps_share tools/mcp/mcp_serve.c # dedicated MCP share request -->

### Bundled Linux compiler identity

A selected installed compiler kit binds the existing `env_root` to its complete
verified source-bundle tree, canonical target and sealed-root policy. The digest
is SHA3-256 over `zcl.app_build.kit_env.v1` plus NUL, the 32-byte tree root,
target plus NUL, and `zcl.app_toolchain.linux_sealed.v1` plus NUL. Host builds
retain their existing capsule identity; the build-record wire and cache-key
format remain unchanged.

Kit builds mount captured, rehashed and sealed regular files into a private
Linux root. Source is read-only, build output has its own writable mapping,
networking is isolated, and `/proc` is empty. Existing resource limits,
Landlock, seccomp and descriptor closure still apply. A failed kit check or
sandbox setup refuses the build without falling back to host tools. This path
requires kernel support for the namespaces, sealing and descriptor closure.

`app toolchain verify` accepts `artifact_dir` and an independently supplied
`descriptor_sha3`. It checks the fixed descriptor and whole bundle without
materializing, selecting or executing it. The installer owns selection; source
content cannot select a compiler. Removing or corrupting a selected kit refuses
new builds and current-environment cache lookup. Opening an already accepted,
exact selected image remains independent of current compiler availability;
source and image integrity checks still apply.

<!-- claim: symbol-present app_toolchain_verify tools/command/app_toolchain.c # inert semantic verifier -->
<!-- claim: symbol-present os_sandbox_kit_enter platform/modules/platform/src/os_sandbox_kit_root.c # sealed private root -->
