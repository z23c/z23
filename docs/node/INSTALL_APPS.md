<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Install Z23 for apps

Try the app workflow in Z23's pre-v1 Personal Compute Network on one machine.
Install and run Sky Combat, then use My Apps to make a copy you can build,
keep and share. The app-only installation runs without a node service.
<!-- claim: symbol-present BOOTSTRAP_APPS tools/install/z23_bootstrap.c # explicit app-only installation -->

On Linux x86_64-v3 with glibc 2.38 or newer, use the pinned installer and
release below. Check both SHA-256 values against a trusted copy of this guide
before use.

```sh
(
    set -eu
    installer_sha=3fcf50f1e68bea88027036f45853ffb44ddbee1263d7c8dcf63e1f5c9e26c77e
    manifest_sha=34c44e65194d0ba9ca95ab858e279a3efcfbc9ba7262b256d9e7e385e3b825f2
    install_tmp=$(mktemp -d) || exit 1
    trap 'rm -rf -- "$install_tmp"' 0
    curl --fail --silent --show-error --location --connect-timeout 10 --max-time 90 --max-filesize 1048576 \
      "https://z23.sh/release/installers/$installer_sha/install_z23.sh" -o "$install_tmp/install_z23.sh" || exit 1
    printf '%s  %s\n' "$installer_sha" "$install_tmp/install_z23.sh" | sha256sum --check --status || exit 1
    bash "$install_tmp/install_z23.sh" --apps \
      --source="https://z23.sh/release/apps/linux-x86_64/$manifest_sha" \
      --manifest-sha256="$manifest_sha" || exit $?
)
```

For other platforms, or if you already have an app-capable release directory,
use its verified installer with `--apps --source=/absolute/path/to/app-release`.
For a source build, use [Getting started](GETTING_STARTED.md).
The installer verifies the release and prints a command to
open the game. Linux desktop registration needs `update-mime-database`; if it
is unavailable, the installer reports a command-line fallback.

Open Sky Combat using the command printed by the installer to try the game.
To change it, open My Apps with the installed executable:

```sh
"$HOME/.local/bin/z23" app library --datadir="$HOME/.local/share/z23-app-data"
```

If you chose another installation prefix, use the executable path printed by
the installer. Keep the same app-data directory for My Apps and your assistant.

Next: [try, change and share an app](../commons/PLUGIN_APPS.md#try-change-and-share-an-app).
Review and keep your version before sharing it.

## Compiler kit source

The pinned Linux release includes a compiler kit. Download its [source and notices](https://z23.sh/release/sources/7a2362f9b69a39f6ffecc886d1e55ca6e8a41a66974b3fc46f22e34a9e78c6bf/README.txt) in seven parts. The reconstructed archive is 409,611,302 bytes. Its SHA-256 is `4abb81f03215e8f76711fd1eacb57a57e7bda8efb5de6d2b62288eb251d6f7e5`.
