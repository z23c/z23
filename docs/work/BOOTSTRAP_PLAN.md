<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Bootstrap plan — not yet a public install path

The intended convenience commands are shown below only to define the target
interface. **Do not publish or use them yet.** The checked-in release pin is
the all-zero sentinel, the front doors refuse, and no public release is cut.

```text
FUTURE, NOT USABLE: curl -fsSL https://z23.sh | sh
FUTURE, NOT USABLE: irm https://z23.sh/install.ps1 | iex
```

The first command will always execute the bytes delivered by the TLS origin
before those bytes can verify anything else. It is therefore a convenience
path for a user who chooses to trust `z23.sh` and its TLS termination. A digest
inside that script, a DNS record under the same domain, or logic implemented by
that script cannot authenticate the first-stage script against a compromised
origin.

A bootstrap described as independently verified must start with an external
anchor: for example, a release-signing public key or exact first-stage digest
obtained outside `z23.sh`. The script must be downloaded, verified against that
anchor, and only then executed. The piped form must never be described as
providing that property. The anchor this plan defines is the out-of-band
pinned `zrs1` release-key set of the signed platform index; "External release
key and recovery/rotation procedure" below defines how those keys are
generated, quorum-signed, rotated and recovered.

## What exists

`platform/packaging/release/build_release.sh` packages `linux-x86_64`, native
`darwin-arm64`, and `windows-x86_64` runtimes. It decides which by reading the
object format of the binary it is handed, not by asking what machine it is
running on.
`tools/scripts/install_z23.sh` accepts a local release directory or an HTTP(S)
mirror, requires an independently supplied manifest digest for a remote
mirror, checks the exact closed manifest, verifies every payload, and installs
the native user service. Linux gets a systemd user unit. On macOS the installer
uses stock `shasum`, immutable manifest-named generations, atomic `current` and
`last-good` links, `plutil`, and modern `launchctl bootstrap`/`bootout`/
`kickstart`. It waits on the typed node boot status, checks the launchd PID's
running-image digest, and restores the prior generation when either proof
fails. Its remote source is not hardcoded. The lifecycle is fault-tested with
isolated launchd fixtures; it has not yet passed the fresh-host physical-Mac
publication acceptance below.

`tools/scripts/install_z23.ps1` is the Windows second stage, mirroring the POSIX
installer: it resolves the expected manifest digest from three pin-attestation
sources (2-of-3 agreeing, any disagreement a loud refusal) or an explicit
`--manifest-sha256=`, fetches the closed Windows member set under bounded
size and time caps, verifies every payload before touching the install
prefix, installs immutable generations under the user profile, promotes
`current` atomically, updates the user PATH without elevation, registers the
per-user `Z23Node` scheduled task, checks local health and rolls back to the
prior generation when startup fails, and prints the local UI URL. Its
`--selftest` proves the pin, quorum and tamper refusals offline. Like the POSIX
installer it has not yet passed fresh-host physical-Windows publication
acceptance below.
<!-- claim: file-present tools/scripts/install_z23.ps1 # the Windows second-stage installer exists -->

`platform/packaging/install/install.sh` and `install.ps1` are fail-closed front-door
shims. Each is roughly thirty lines and makes exactly one decision: it names
the machine, fetches the one C23 bootstrap binary published for it, checks its
SHA-256 against a digest baked into the shim, and runs it with every argument
forwarded. Their all-zero baked digest is the sentinel that means no bootstrap
is published, and both refuse on it before touching a network. The POSIX shim
names `linux-x86_64` and nothing else; the PowerShell shim has no Windows row
at all, even though a Windows runtime is now built and packaged — see
"Platform work" below for what stands between built and published.

Every other front-door decision — the three pin channels, the agreement rule,
the platform refusal, the second-stage installer verification and the handoff —
lives in `tools/install/z23_bootstrap.c` over the pure `platform/modules/install` library,
written once for every platform and executed only after a digest check. This
matters because a shim served at the domain is executing before anything has
been verified, so logic inside it is logic a compromised origin replaces for
free; the shim's remaining surface is one hash comparison. When a signed
platform index is configured, the same program changes authority: the three
pin channels are not consulted and a PQ-verified index names every digest the
rest of the run consumes. The judgement is
proved by the `z23_front_door` test group and driven end to end against the
real binary by `tools/install/install_selftest.c`, with its signed-index mode
driven by `tools/install/install_selftest_pindex.c`.
<!-- claim: file-present tools/install/install_selftest_pindex.c # the signed-index end-to-end selftest exists -->
<!-- claim: symbol-present fd_pindex_mirror_fetch tools/install/z23_bootstrap.c # the bootstrap wires bounded mirror failover -->

`platform/packaging/release/build_release.sh --front-door` is the release cutter's
front-door stage: it packages `z23-bootstrap` per platform triple under
`bootstrap/<triple>/` and writes the digests into COPIES of both shims, so the
copies that get served name real bytes while the copies in this repository stay
all-zero refusals. `tools/lint/lintc/gate_published_platforms.c` refuses any
platform either shim claims that the cutter cannot actually produce a bootstrap
for, and refuses a non-sentinel digest checked into the tree.

The three current pin channels are:

1. a value baked into the front-door bytes;
2. a DNS TXT record;
3. a repository file fetched over HTTPS.

They provide consistency and rollout diagnostics after an honestly obtained
front door starts. They are not three cryptographically independent trust
roots. The current judge refuses any valid disagreement, refuses fewer than
two answering channels, and reports unavailable channels. The pin binds the
second-stage installer and one release manifest; it does not authenticate the
already-running front door.

## Release authority: the signed platform index

The externally anchored signature is implemented and tested. The canonical
`z23-pindex-v1` format, its policy judge and its platform-triple lookup are
`platform/modules/install/src/front_door_platform_index.c`; the signature
authority is `platform/modules/install/src/front_door_pindex_auth.c`. For every
platform triple the index binds:

- the exact bootstrap, second-stage installer and release-manifest digests;
- immutable release identity (`release_id`, monotonic `seq`) with a bounded
  validity window (`issued` before `expires`); and
- the list of interchangeable transport mirrors.

The signature authority on this path is pure post-quantum (`HASH_PQ_ONLY`): a
real FIPS 205 SLH-DSA-SHAKE-128s signature over the canonical index bytes plus
a SHA3-512 binding of the signer's 32-byte pair key id — no elliptic-curve
primitive is verified here. A pin file names the pinned `zrs1` signers, and a
`threshold k` line makes acceptance require k distinct pinned signers; expiry
and the `min_seq` rollback floor are enforced after the crypto check.

Three native operator commands drive the pipeline:

- `z23 ops release index-build` assembles canonical index bytes from the
  platform-triple digests and mirrors, round-trip parses them, and writes them
  exactly once (`INDEX_EXISTS` refuses an existing output file);
- `z23 ops release index-sign` signs canonical bytes with an owner-only
  `0600`/`0400` 48-byte (96-hex) seed file, binding the pair key id via
  SHA3-512 (`SIG_EXISTS` refuses overwrite, a world-readable seed is
  refused), and wipes all secret material before returning; and
- `z23 ops release index-verify` is the read-only receiver check: pinned
  keys, threshold, expiry and `--min_seq=` anti-rollback, with optional
  platform-triple digest lookup.

`tools/install/z23_bootstrap.c` consumes the index on every platform — Linux
`z23-bootstrap` and Windows `z23-bootstrap.exe` share
`platform/modules/install/src/front_door_platform.c`. When
`Z23_RELEASE_INDEX_URL`, `Z23_RELEASE_INDEX_SIG_URL` and
`Z23_RELEASE_PINS_FILE` are configured together, the three pin channels are
not consulted, the PQ-verified index is the release authority, and bounded
mirror failover (`fd_pindex_mirror_fetch`) accepts only bytes the index names;
any partial configuration is a refusal, never a silent fallback.

The end-to-end proof drives the real bootstrap binary:
`tools/install/install_selftest_pindex.c` signs real fixtures with the real
FIPS 205 signer and covers the unavailable-primary fallback, the
tampered-primary refusal, all-mirrors-tampered refusal, identical installed
bytes from two unrelated mirrors, the tampered-index, bad-signature, expiry
and rollback refusals, the fail-closed partial configuration, and the k-of-n
signature channel: a 2-of-3 distinct-key quorum pass, a below-threshold
refusal and a duplicate-key replay refusal, all over a comma-separated
signature URL list; it runs inside the `check-z23-release-install` lint gate.
`tests/harness/src/front_door_pindex_crypto_cases.c` (in the `z23_front_door`
group) proves the signature envelope round-trip, k-of-n quorum verification,
single-bit tamper refusal on both the key binding and the SLH-DSA signature,
expiry and rollback policy, and the three operator commands end to end.

The older `z23-pin-v1` single-manifest judgement still runs when no index is
configured, and still cannot describe per-platform manifests; the platform
index is the format a multi-platform publication uses.
<!-- claim: file-present platform/modules/install/src/front_door_platform_index.c # the canonical index format and policy judge -->
<!-- claim: file-present platform/modules/install/src/front_door_pindex_auth.c # the PQ signature authority -->
<!-- claim: file-present tools/command/native_ops_release_index_build.c # the index-build command -->
<!-- claim: file-present tools/command/native_ops_release_index_sign.c # the index-sign command -->
<!-- claim: file-present tools/command/native_ops_release_index_verify.c # the index-verify command -->
<!-- claim: file-present tests/harness/src/front_door_pindex_crypto_cases.c # the real-crypto pindex cases in the z23_front_door group -->

DNS, the repository, and the domain may distribute the same signed index.
Their agreement improves availability and exposes partial publication, but the
external signing key is the authority. A mirror supplies bytes only. It cannot
select the release, change the accepted digest, or become trusted because it is
fast or operated by this project.

## External release key and recovery/rotation procedure

This is the procedure publication gate 1 requires. It uses the same `zrs1`
public-pin contract as the release docs
([PQ_HYBRID_RELEASE_SIGNATURE.md](PQ_HYBRID_RELEASE_SIGNATURE.md)): a pin is
public, a seed is private, and a `threshold k` line turns the pin set into a
k-of-n owner gate. Nothing here stores a secret on a mirror, a CI host, or in
a git repository.

### Key generation and offline custody

1. Generate each signer's seed offline, on a separate operator machine, with
   `z23 zcode release keygen_pq` and a new absolute `pq_seed_file`: it draws
   48 host CSPRNG bytes, writes them as 96 lowercase hex at mode `0600`
   (exclusive create, never overwritten), and prints only the derived
   SLH-DSA-SHAKE-128s public key and a ready pin line. The seed is never
   printed or logged.
2. Give each signer a distinct 32-byte pair key id (64 non-zero lowercase
   hex). `z23 ops release index-sign` reports the matching pin line
   (`zrs1 <pair_key_id> 0 <pq_pk>`), so a signer publishes exactly that line.
3. Keep seeds owner-only (`0600`/`0400`) on the machines that sign;
   `z23 ops release index-sign` refuses a world-readable or wrong-shape seed
   file. Publish only pin lines, across independent out-of-band channels: the
   git repository pin set, a DNS TXT record, and operator-signed release
   notes. A channel distributes pins; none of them is an authority.

### Quorum signing (k-of-n)

1. Assemble the immutable release artifacts and their `SHA256SUMS` per
   platform.
2. Build the canonical index once, with `z23 ops release index-build`
   (`--release_id`, `--seq`, `--issued`, `--expires`, `--mirrors`,
   `--platforms`, `--out_file`). Make `seq` strictly increase with every
   published index and bound the release's life with `expires`; the canonical
   authority refuses the opposite.
3. On each of k signer machines, sign the same canonical bytes with
   `z23 ops release index-sign` (`--index_file`, `--pair_key_id`,
   `--pq_seed_file`, `--out_file`). Each signature is an independent detached
   envelope; signers never meet or share secret material.
4. Verify locally before publishing anything:
   `z23 ops release index-verify --index_file=... --pin_file=...
   --sig_files=<sig1>,<sig2> --min_seq=<last published seq>`. This is the
   release-side quorum gate: k distinct pinned signers, validity window and
   rollback floor, all offline.
5. Publish byte-identical immutable files to at least two independent
   mirrors, then the index and its signatures, and only then update
   front-door pointers.

That receiving-side boundary is closed: `z23-bootstrap` now accepts a
comma-separated list of signature URLs (up to `FD_PINDEX_MAX_PINS`) in
`Z23_RELEASE_INDEX_SIG_URL`, fetches and parses every named envelope, and
enforces the `threshold K` distinct-key quorum through
`fd_pindex_verify_authority()` before any mirror is fetched or the installer
runs — a single URL stays the list of one, and
`tools/install/install_selftest_pindex.c` proves the 2-of-3 pass, the
below-threshold refusal and the duplicate-key replay refusal against the real
binary. No publication sentinel or physical Windows/Mac blocker moves: the
checked-in shims still refuse on the all-zero digest, and publication still
waits on the gates below.
<!-- claim: symbol-present pdx_sig_list_load tools/install/z23_bootstrap.c # the bootstrap fetches the comma-separated k-of-n signature envelope list -->
<!-- claim: symbol-present isf_case_pindex_quorum_pass tools/install/install_selftest_pindex.c # the real-binary k-of-n quorum selftest cases exist -->

### Planned key rotation (dual-pin overlap)

1. Generate the successor signer offline, exactly as above.
2. Ship a release whose pin set includes both the current and the successor
   keys, signed by the current quorum, and let receivers adopt the widened
   pin set through the same out-of-band channels.
3. Once the widened set is adopted, advance `seq` and sign with the new
   quorum.
4. Retire the predecessor key by shipping a subsequent pin set without it.
   Rotation is a pin-set rollout over out-of-band channels; no verifier
   changes.

### Compromise and emergency recovery

1. Halt publication immediately.
2. Either revert the public front-door shims to the all-zero sentinel (no
   bootstrap is published at all), or publish a higher-`seq` index signed by
   the remaining uncompromised keys of the quorum, whose pin set excludes the
   compromised key.
3. `min_seq` anti-rollback is monotonic per receiver: an attacker holding
   fewer than k seeds cannot produce an index the quorum gate accepts, and a
   revoked key stops counting the moment receivers adopt a pin set without
   it. Forging a single SLH-DSA-SHAKE-128s signature without a seed is the
   hard problem the scheme is chosen for.
4. A compromised mirror can only cause denial of service: wrong bytes are
   refused by the digest check and an absent mirror is routed around by
   bounded failover. A mirror never selects a release.
5. Re-key the compromised signer through the dual-pin overlap procedure
   above, and treat every seed that shared storage with it as compromised.

### Convenience is not verification

The piped commands at the top of this page stay TLS-origin convenience: they
execute the bytes `z23.sh` delivers, and TLS with the domain says nothing
about those bytes beyond transport. An externally verified bootstrap starts
from the out-of-band pinned `zrs1` release keys and the verified
`z23-bootstrap` digest: check the first-stage digest against an anchor
obtained outside the domain, then let the PQ-verified platform index name
every later digest. That distinction is publication gate 5.

## Mirror behavior

The second-stage installer already accepts any explicitly selected node or
HTTP(S) mirror. The default front door, with no index configured, does not
discover the swarm or fail over between mirrors: unless `Z23_RELEASE_SOURCE`
is set, it downloads the runtime from `z23.sh/release/<platform>`.

The signed-index mode does what the public path requires: it tries bounded
mirrors in a deterministic or randomized order and accepts the first bytes
that match the indexed digest, counting every mirror it refused.
`tools/install/install_selftest_pindex.c` covers an unavailable primary, a
tampered mirror, successful fallback, and identical installed bytes from two
unrelated mirrors. What remains is operational, not code: no public mirror
serves a release yet, and the default public path is not switched to the
signed index until the publication gate below opens. Peer discovery and
mirror selection must not change release authority.

## Private fleet joining

The intended flow is: install Z23, enter one invitation through a private
local input, connect over onion, and approve the requested access locally.
This is an acceptance requirement, not a claim that the current installers
complete that flow. Windows must use the same native C23 policy as Linux and
macOS; platform shims only start the verified native program.

Fleet invitation exchange must verify the expected onion service identity
and separately authenticate both application identities before admission. It must
not race direct TCP/UDP candidates, resolve the onion name through public
DNS, use a public onion gateway, or silently fall back to clearnet. An
unavailable Tor runtime or unreachable onion service produces a bounded,
actionable refusal. Downloading the public installer from `z23.sh` remains
a separate HTTPS operation and must never receive the invitation.

No central join registry, analytics endpoint, or public fleet membership
directory is part of this flow. Reuse the existing invitation, identity,
admission, and receipt authorities, extending their versioned contracts where
needed; an existing signature or expiry check does not establish every gate
below. Invites bind the expected operator and requested scope, expire, and
refuse replay or tampering under receiver-local policy. A friendly short
name is not an authentication secret. Invitation secrets must stay out of
process arguments, URLs, shell history, diagnostics, and public board/wiki
posts; noninteractive callers need a bounded private input channel.

Joining does not grant unrestricted machine access. Each receiving operator
controls peer admission, allowed tasks and paths, resource limits, lease
duration, cancellation, and revocation. Any machine-access tunnel uses the
same onion transport and explicit local access policy. Fleet membership
grants no wallet, consensus, deployment, or arbitrary shell authority.
Private operational evidence stays local or within the authorized fleet;
public development pages contain no invitation secrets or machine topology.

Onion services protect endpoint location, but neither onion transport nor
the absence of analytics guarantees that activity cannot be correlated.
Application content, stable identities, timing, and a compromised endpoint
can disclose information. State the actual privacy boundary rather than
promising untrackability. See the Tor Project's
[operational security guidance](https://community.torproject.org/onion-services/advanced/opsec/).

The loopback half of acceptance is frozen:
`tests/harness/src/test_mesh_invite_loopback.c` drives the real join path over
real TCP Noise and records refusal fixtures for an invalid token, a wrong
operator/host Noise pin, a tampered invite secret, an expired invite, a
replayed redemption, a denied or invalid scope, unavailable Noise, and an
unavailable Tor runtime on an `.onion` endpoint — a bounded refusal with no
clearnet TCP fallback — and proves the serialized refusal diagnostics leak no
invite secret. What remains is the physical two-host observation: two
consenting hosts, including a native Windows receiver, completing the exact
invitation exchange. Exercise the join handler behind a controlled
network/resolver boundary that records and refuses any path outside its onion
transport; the Tor runtime's own relay connections remain separate. Scan
captured diagnostics for invite secrets and observe refusal of attempted
direct fallback, public DNS lookup of the onion name, and join analytics
requests. Verify that cancellation and revocation stop authorized work and
that blockchain responsiveness retains priority. A parsed invitation or a
cross-linked executable alone does not satisfy these gates.
<!-- claim: file-present tests/harness/src/test_mesh_invite_loopback.c # the loopback refusal fixtures are frozen -->
<!-- claim: symbol-present mesh_invite_refusal_onion tests/harness/src/test_mesh_invite_loopback.c # the no-Tor onion refusal fixture -->

## Platform work

- **Linux-x86_64:** packaging and the systemd installer exist. The external
  authority is implemented and tested; publication still waits on immutable
  hosting and mirror acceptance.
- **macOS:** the native node build, audited `darwin-arm64` release package, and
  transactional launchd installer exist. No Linux host can produce a Mach-O,
  and Linux confinement claims are not made on macOS. Publication remains
  blocked on a fresh physical-Mac install, login/reboot persistence, real
  running-image qualification, and failed-upgrade rollback. The exact
  sequence a Mac worker runs is below.
- **Windows-x86_64:** a runtime is BUILT and PACKAGED, and still not
  published. `build_release.sh --platform windows-x86_64` produces a real
  x86-64 PE with an exact closed SHA-256 manifest, and the second-stage
  PowerShell installer now exists: `tools/scripts/install_z23.ps1`, with its
  own offline `--selftest`. The runtime has still never been executed — the
  host that builds it has no Windows machine and no Wine — and no service or
  scheduled-task lifecycle has been accepted on a physical Windows host. The
  front door stays a refusal scaffold until both change.

Cross-platform acceptance requires a native package, native service lifecycle,
fresh-host install, restart persistence, exact running-image qualification,
and rollback proof on each platform. A successful build is none of those.

## Building a release for another platform

`platform/packaging/release/build_release.sh` packages `linux-x86_64`,
`darwin-arm64`, and `windows-x86_64`. None is published yet; each is produced
from this checkout and verified by an exact closed SHA256SUMS manifest.

```text
# linux-x86_64 (native)
make vendor && make tor-full
make -j"$(nproc)" z23 z23-package-verify z23-acme
platform/packaging/release/build_release.sh --platform linux-x86_64

# windows-x86_64 (cross-linked on Linux; needs LLVM Clang major 23 and the
# mingw-w64 target sysroot, e.g. Debian/Ubuntu's mingw-w64 package)
VENDOR_TARGET=x86_64-w64-mingw32 tools/scripts/build_vendor.sh
make ZCL_TARGET=windows-x86_64 -j"$(nproc)" z23 z23-acme
platform/packaging/release/build_release.sh --platform windows-x86_64
```

The Windows cross build uses clang, not the mingw-w64 gcc: every mingw-w64
gcc Debian and Ubuntu package is GCC 13, which does not accept `-std=c23`,
and the C23 toolchain gate refuses it. clang reaches the same target with
`--target=x86_64-w64-mingw32` over the same sysroot headers, CRT and libgcc.

The Windows release carries three executables, not four. There is no Windows
`z23-package-verify`: that worker compiles and executes downloaded
package code and is safe only because it confines every child with seccomp,
Landlock and POSIX rlimits, none of which exist for it on Windows. The
Makefile refuses to build it there rather than produce an unconfined program
under a name that promises confinement.

The Windows runtime is **built and packaged, not published**. It has never
been executed: this host has no Windows machine and no Wine, so the evidence
stops at "genuine x86-64 PE that links and imports only Windows system DLLs".
The second-stage installer exists (`tools/scripts/install_z23.ps1`, mirrored
from `tools/scripts/install_z23.sh`) and self-tests offline, but no physical
Windows host has observed a fresh install, reboot persistence, running-image
qualification, or failed-upgrade rollback.
`platform/packaging/install/install.ps1` therefore still publishes no platform.
<!-- claim: file-present tools/scripts/install_z23.ps1 # the Windows second-stage installer exists -->
<!-- claim: symbol-present isf_case_boot_pindex tools/install/install_selftest.c # the signed-index selftest runs in the front-door case list -->

## macOS: what a Mac worker has to run

No Linux host can produce a Mach-O for this project. Cross-linking to Darwin
needs the macOS SDK — its headers and `libSystem.tbd` — which Apple does not
permit redistributing, so the SDK can only come off a Mac the operator owns.
This is a licensing wall, not a missing feature, so the packager accepts
Darwin only when it is running natively on qualified Apple hardware.

The historical arm64 macOS 26.0.1 baseline used Apple Clang 17. For a
current native build, install LLVM Clang major 23 separately and select it
as the C compiler; retain Xcode command line tools for the SDK and platform
linker. The `MAKEFLAGS` assignments below act as make command-line overrides,
including recursive makes invoked by packaging. A fresh package requires its
own qualification. On an Apple Silicon Mac run the following in order.

```bash
# 0. Toolchain and the one extra build-time tool this repo needs.
xcode-select --install        # SDK, ld, strip, otool, nm, make
export MAKEFLAGS="CC=/path/to/llvm-23/bin/clang CXX=/path/to/llvm-23/bin/clang++"
brew install cmake            # vendored libsecp256k1-darwin.a

# 1. Vendor archives for this Mac. Native, not cross: leave VENDOR_TARGET
#    unset. Produces vendor/lib/libsecp256k1-darwin.a among the rest.
make vendor

# 2. The embedded Tor archives. Without them the link silently selects the
#    offline stub and the onion claim is false.
make tor-full

# 3. The node and the workers.
make -j"$(sysctl -n hw.ncpu)" z23 z23-package-verify z23-acme

# 4. Package the measured thin Apple Silicon runtime.
platform/packaging/release/build_release.sh --platform darwin-arm64
```

The runtime cutter is proved natively on Apple Silicon. It
uses `lipo -archs` as the Mach-O slice authority, accepts exactly thin arm64,
uses Apple's `strip -S -x`, falls back to stock `shasum -a 256` and BSD
`stat`, and retains the four-member runtime set. The verifier is deliberately
present so it can inspect exact inputs and report capability; downloaded
source execution still refuses without a qualified full-isolation worker.

Every shipped source and vendor archive is built with a macOS 14.0 deployment
floor. The cutter reads each executable's `LC_BUILD_VERSION` and refuses the
set unless every member reports `minos 14.0`; it then applies the Mach-O
dependency audit to all four executables. The node, package verifier, ACME
worker, bootstrap helper, SQLite, secp256k1, OpenSSL, libevent, and embedded
Tor have all been observed at that floor. The closed manifest verifies with
stock macOS tools, and `z23`/`zclassic23` remain one hardlinked payload.

The Linux-only audits are already correctly skipped: `gate_ci_symbol_floor.c`
is a glibc-symbol question and runs only for `linux-x86_64`, and
`tools/scripts/check_c23_node_binary.sh` already carries a Mach-O branch that
audits `otool -L` dependencies and weak-undefined symbols.

Runtime packaging does not add macOS to `PUBLISHED_PLATFORMS`. The native
installer transaction now exists and its isolated fault proof is green, but
publication still needs the exact packaged release installed on a fresh Mac,
login/reboot persistence, physical-process qualification, and rollback of a
real failed candidate — the same bar the "Platform work" list above states.

## Certificates and hosting

The public command also depends on working DNS, HTTPS, and certificate renewal.
Certificate challenge-serving work does not itself prove unattended issuance
or renewal. The accepted deployment must demonstrate initial issuance,
renewal, certificate reload without a node restart, expiry monitoring, and
failover of the small front-door files. Until that acceptance is recorded,
certificate operation remains an operator responsibility.

The four project machines may serve identical immutable files, with faster
machines preferred for transport. No machine is an authority merely because
it serves `z23.sh`. Losing any one mirror must not prevent installation when
another mirror has the exact signed release.

## Working with coding agents

Bootstrap and service setup must be non-interactive and return stable exit
codes. Every refusal must name the protected invariant. The verified
`AGENT_CARD.md` may describe the installed command surface, but fetching or
reading it does not grant deployment, wallet, consensus, or shell authority.

## Publication gate

Keep `platform/packaging/install/RELEASE_PIN` at the all-zero sentinel until all of the
following are true:

1. an external release key and recovery/rotation procedure are documented —
   done: "External release key and recovery/rotation procedure" above;
2. the signed platform index and rollback rule are implemented and tested —
   done: "Release authority: the signed platform index" above;
3. at least two independent mirrors serve byte-identical immutable artifacts —
   open: the failover proof runs against local fixtures, and no public mirror
   serves a release yet;
4. the enabled platform passes fresh install, restart, qualification, fallback,
   tamper refusal, and rollback acceptance — open: the physical acceptance
   each "Platform work" bullet above still names; and
5. the public documentation distinguishes TLS-origin convenience from an
   externally verified bootstrap — done: this page opens with that
   distinction and "Convenience is not verification" restates it.

A partial publish must refuse. Publication across DNS, repository, and mirrors
is not atomic, so staged rollout and rollback must be tested rather than
described as a single motion.
<!-- claim: gate-passes check-published-platforms # the tree still publishes nothing: every checked-in digest is the all-zero sentinel -->
