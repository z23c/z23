# Hosting the z23 Block Explorer over HTTPS on your own domain

z23 **is its own web server** — the explorer, REST API, and onion service are
all served by the single binary's built-in HTTPS server (`core/modules/net/src/https_server.c`).
**There is no nginx / Caddy / reverse proxy, and you should never add one.** One C
binary is the entire serving surface.

This guide covers: (A) the architecture, (B) the exact runbook to bring up
`https://yourdomain.example`, and (C) how anyone can host the explorer on their
own domain.

---

## A. How it serves

| Surface | Where | Status |
|---|---|---|
| Onion (`.onion`) | embedded Tor → `onion_service.c` → explorer controllers | always on with `-tor` |
| Clearnet HTTPS | node's own server on **port 8443** | on **iff** a TLS cert is present |
| Clearnet HTTP | port **8080** (8443 − 363) | redirect → HTTPS |

At boot, `engine/composition/src/boot_frontend_services.c:boot_https_explorer_start()`:
1. Looks for `~/.zclassic-c23/ssl/fullchain.pem` + `~/.zclassic-c23/ssl/privkey.pem`
   (datadir-relative; replace `~/.zclassic-c23` with your `-datadir`).
2. If absent → logs `HTTPS: no cert … not on clearnet` and stays onion-only.
3. If present and the node is near tip → `https_server_start_on_port(cert, key,
   <httpsdomain>, 8443, 8080)`. (During IBD it defers and auto-starts near tip.)

The node binds the high ports (8443/8080) **unprivileged**. Public **443/80** reach it
via a tiny **linger port-forward service** (below) — the node itself never binds 443.
The project-owned forwarder receives one file capability through `sudo setcap`.
Routine service management then uses the operator's user service without sudo.

> Note: the TLS servername is optional. Pass `-httpsdomain=yourdomain.example` to
> set it explicitly; otherwise it is left unset (`boot_frontend_services.c`) and the
> HTTP→HTTPS redirect falls back to the request's own `Host` header. With a single
> cert the server presents that cert regardless of SNI, so any domain works.

> Note: automatic certificate renewal, built into the node itself (no certbot,
> no external program), is in progress on another branch of work. It is not
> done yet. Everything below — certbot, its systemd timer, and the deploy-hook
> — is the current, manual mechanism and still applies until that lands.

---

## B. Runbook — bring up `https://yourdomain.example`

Prereqs: DNS `yourdomain.example → your.server.ip` ✅, a Let's Encrypt cert for
`yourdomain.example` exists and auto-renews (`certbot.timer`) ✅, the node runs the
explorer profile ✅. Two privileged commands, both auto-detect your user / datadir /
domain (override with `ZCL_EXPLORER_USER` / `ZCL_EXPLORER_DATADIR` /
`ZCL_EXPLORER_DOMAIN` if needed):

```bash
# 1. Install the cert where the node reads it (<datadir>/ssl) and wire a
#    certbot renewal deploy-hook so it stays fresh. Auto-detects the operator
#    (from sudo), the datadir, and the cert domain (the sole cert under
#    /etc/letsencrypt/live/). The ONLY privileged action for the cert.
sudo bash tools/scripts/zcl-explorer-cert.sh
#    Multiple certs? Name the one to use:
#    ZCL_EXPLORER_DOMAIN=yourdomain.example sudo -E bash tools/scripts/zcl-explorer-cert.sh

# 2. Forward public 443→8443 with the linger forwarder. 443-ONLY by design:
#    port 8080 belongs to the `zcl-supply` stats service — we leave it ALONE and do
#    NOT retire it. The clearnet explorer is HTTPS-only (no plain-HTTP redirect),
#    which is the safer posture anyway. This builds a tiny project-owned forwarder,
#    installs a user-linger service, and (its ONLY privileged action) sets ONE file
#    capability on it. Run this ONE command — after it, the agent manages the
#    service without sudo:
sudo bash tools/scripts/zcl-portfwd-setup.sh
```

That single command:
- builds `~/.local/bin/zcl-portfwd` (the forwarder),
- installs `~/.config/systemd/user/zcl-portfwd.service`,
- runs `setcap 'cap_net_bind_service=+ep' ~/.local/bin/zcl-portfwd` (the **one** privileged line),
- enables + starts the service under linger (survives reboot).

From then on the agent (or you) manage the installed service **without sudo**:

```bash
systemctl --user start   zcl-portfwd     # or stop / restart
systemctl --user status  zcl-portfwd
bash tools/scripts/zcl-portfwd-setup.sh --status      # forwarder/cap/unit/service health
bash tools/scripts/zcl-portfwd-setup.sh --uninstall   # tear it all down (no sudo)
```

**Why a capped forwarder, not setcap on the node or system socat?** The capability
lives on the forwarder file, so it **survives `make deploy`** (which rebuilds the
node binary and would otherwise drop the cap). It's scoped to the small forwarder —
not the whole node, not system-wide socat. TLS still terminates inside the node;
the forwarder is a dumb byte pipe.

### Keep routine updates unprivileged

Treat the capability-bearing forwarder as a stable host component. Keep its
executable and user-unit overrides outside app and node release directories.
Do not rerun the forwarder setup installer during routine app, node or router
updates. Preserve the existing forwarding destination, including any deployed
fleet router, when updating those components.

For an immutable installation, retain the reviewed forwarder at a path named
for its binary digest and point a user-unit override at that exact file. Before
and after deployment, inspect the effective command and that file's capability:

```sh
systemctl --user show zcl-portfwd.service -p ExecStart -p ActiveState
getcap /absolute/path/to/the/installed/forwarder
```

The existing capability is not permission to grant capabilities to replacement
files. If the privileged forwarder itself needs replacing, stage and review the
new binary, then arrange its capability grant before activation. Routine service
restarts and updates to the unprivileged applications do not require that step.

```bash
# 3. Restart the node so boot starts the HTTPS server with the new cert.
#    (Do this AFTER the restart-durability fix is deployed — a cold-import node must
#    not be restarted casually; see docs/TENACITY.md.)
systemctl --user restart z23-node

# 4. Verify (substitute your domain).
sleep 20
curl -sS -o /dev/null -w "HTTPS %{http_code}\n" https://yourdomain.example/explorer
curl -sS -o /dev/null -w "HTTP→ %{http_code} %{redirect_url}\n" http://yourdomain.example/
```

Expected: `HTTPS 200` on `/explorer`. An external HTTP redirect also
requires an explicit port-80 forwarding configuration; the default forwards
443 only.

---

## C. Host the explorer on YOUR domain

Same shape — substitute your domain and datadir.

1. **DNS:** point an `A` record `yourdomain → your.server.ip`.
2. **Run the node** with the explorer profile (default) and `-tor` if you also want the
   onion. Note its `-datadir` (default `~/.zclassic-c23`) and HTTPS port (default 8443).
3. **Get a cert** (Let's Encrypt). Easiest is certbot standalone — but the node may be
   the only thing you want on 443, so issue while 443 is free, or use the DNS-01
   challenge:
   ```bash
   sudo certbot certonly --standalone -d yourdomain        # needs 80 free briefly
   # or, no open port needed:
   sudo certbot certonly --preferred-challenges dns -d yourdomain
   ```
4. **Install the cert** into `<datadir>/ssl/fullchain.pem` + `privkey.pem`, owned by the
   node's user (mode 644 / 600). Wire the certbot `renewal-hooks/deploy` script from §B.2
   with your domain + datadir so renewals stay in sync.
5. **443-only by default — leave 8080 alone.** The forwarder ships forwarding only
   `443→8443` (HTTPS). If you run other services on 8080 (e.g. `zcl-supply`), they
   are untouched. The clearnet explorer is HTTPS-only; to also redirect plain HTTP,
   first give the node a redirect port that doesn't collide, then add an `80:…` pair.
6. **Forward 443→8443** — run the one setup command (443-only by design; port 80
   is not forwarded), then the agent
   owns it:
   ```bash
   # ONE privileged command (its only sudo line is a single setcap):
   sudo bash tools/scripts/zcl-portfwd-setup.sh
   # afterwards, no sudo ever — manage with:
   systemctl --user enable --now zcl-portfwd
   systemctl --user status zcl-portfwd
   ```
   The capability sits on `~/.local/bin/zcl-portfwd`, so it survives node
   redeploys; the node binary stays unprivileged. (If you'd rather, the classic
   alternatives still work — `setcap` on the node itself, `authbind`, or an
   iptables/nftables REDIRECT — but the capped forwarder is the recommended,
   redeploy-proof, no-runtime-root posture.)
7. **Restart the node**, then `curl https://yourdomain/explorer`.

Pages available: `/explorer` (dashboard), `/explorer/block/<hash>`, `/explorer/tx/<txid>`,
`/explorer/address/<addr>`, `/explorer/stats`, `/explorer/factoids`, `/explorer/hodl`
(HodlWave). `/wallet` and top-level `/api/*` are operator-private (not served on the
public/onion surface by design).

**No nginx. No reverse proxy. The node is the server.**

---

## D. Troubleshooting — "the site stopped loading"

The clearnet explorer has exactly three moving parts. Diagnose them in order
(all read-only, no sudo):

```bash
DD=~/.zclassic-c23                       # your -datadir
# 1. DNS still points at this box?
getent hosts yourdomain.example
# 2. Is the public 443 forwarder up?
systemctl --user is-active zcl-portfwd
# 3. Is the node actually serving HTTPS on its high port 8443?
ss -ltn | grep 8443 || echo "NOT LISTENING on 8443 — node is onion-only"
# why? the boot decision is logged:
grep -aE 'HTTPS|cert' "$DD/node.log" | tail
```

**The common failure: nothing on 8443, log says `HTTPS: no cert … not on
clearnet`.** The node only binds 8443 if `<datadir>/ssl/fullchain.pem` +
`privkey.pem` are present at boot. The certbot **deploy-hook only refreshes
those on renewal** (~every 60 days), so anything that replaces the `ssl/` dir
*between* renewals silently takes the site down until you restore it:

- the datadir was rebuilt / re-seeded / swapped (e.g. a snapshot redeploy),
- the node was pointed at a new `-datadir` that never had the cert installed,
- `ssl/` was deleted.

**Recovery (no sudo) — restore the cert into the active datadir, then restart:**

```bash
DD=~/.zclassic-c23
# Source A (preferred): the live Let's Encrypt cert, if your user can read it.
SRC=/etc/letsencrypt/live/yourdomain.example
# Source B (fallback): a recent owner-readable copy from another datadir.
#   find ~ -name fullchain.pem -path '*/ssl/*'   # then pick the NEWEST valid one:
#   openssl x509 -in <copy>/fullchain.pem -noout -enddate

mkdir -p "$DD/ssl"
install -m 644 "$SRC/fullchain.pem" "$DD/ssl/fullchain.pem"
install -m 600 "$SRC/privkey.pem"   "$DD/ssl/privkey.pem"
# verify cert and key are a pair (works for RSA *and* ECDSA Let's Encrypt keys):
diff <(openssl x509 -in "$DD/ssl/fullchain.pem" -noout -pubkey) \
     <(openssl pkey -in "$DD/ssl/privkey.pem" -pubout) && echo "cert/key MATCH"

systemctl --user restart z23-node      # boot re-reads ssl/ and binds 8443
```

After restart the node re-reads `ssl/` at boot. If it was mid-IBD/refold it
**defers HTTPS and auto-starts it near tip** — so on a snapshot-loader node the
site comes back a few minutes after restart, not instantly. Confirm:

```bash
sleep 30; ss -ltn | grep 8443
curl -sk -o /dev/null -w "HTTPS %{http_code}\n" https://yourdomain.example/explorer
```

**Permanent fix if your datadir gets rebuilt often:** keep the cert outside the
datadir and symlink it in (`ln -s /etc/letsencrypt/live/<domain> <datadir>/ssl`
won't work — the node reads two specific filenames and the privkey must be
group-readable by the node user), or re-run `tools/scripts/zcl-explorer-cert.sh`
as part of your redeploy so a fresh datadir always gets the current cert.

---

## E. Data completeness — what a snapshot-loader node can and can't show

The explorer renders **projections** — read-only views the node folds from block
bodies as it validates them (`/explorer/tokens` ← `zslp_tokens`, address history,
the full tx index, ZNAM names, etc.). **A projection only contains what the node
actually processed.**

This matters because there are two ways to reach tip:

| Bootstrap | UTXO set | Historical block bodies | Body-derived projections (tokens, tx/address history below the seed) |
|---|---|---|---|
| **Full sync** (P2P from genesis, or legacy `--importblockindex` of a `zclassicd` datadir) | complete | **on disk** | **complete** — explorer shows everything |
| **Snapshot loader** (`-load-snapshot-at-own-height=<utxo-seed-H>.snapshot`) | assisted payload @ H; digest + chain location checked, derivation unproven | **only blocks above H** (fetched P2P after seed) | **empty/partial below H** — tokens, old tx/address pages, names blank |

The snapshot carries a claimed UTXO set at height H, not the bodies. Its digest
protects the transferred bytes and its anchor matches a validated header, but
ZClassic headers do not commit UTXO or shielded roots. An assisted loader can
become operational quickly, but it is not sovereign or suitable for stable
wallet spending until full-history promotion; its
explorer will show **no ZSLP tokens, no historical tx/address lookups, no ZNAM
names registered below H** — because those genesis transactions live in bodies
the node skipped. Symptom: `/explorer/tokens` returns `200` but lists nothing;
`zslp_listtokens` returns `[]`; the `blocks/` dir holds only a handful of recent
`blk*.dat` files.

**Decide the node's role:**

- **Consensus / wallet / "reach tip and stay robust" node** → prefer locally
  self-verified full-history state. An assisted snapshot may shorten readiness,
  but keep wallet spending, mining, and snapshot re-serving disabled until
  sovereignty promotion proves complete state.
- **Public canonical explorer** → historical pages require the full archive
  and an appropriate full-history fold and projection rebuild. Follow the
  [sync guide](node/SYNC.md) and, where applicable, the separate
  [shielded-history importer](node/shielded-history-importer.md); assisted
  import alone does not prove full history. Prove recovery on a copy and obtain
  the required owner authority before any canonical datadir action. Do not use
  the `-load-snapshot-at-own-height` loader for complete history pages.

**Inspect local archive and projection clues (read-only, no sudo):**

File and row counts do not prove complete, validated history or sovereignty.
Use the current typed status and the sync guide to inspect those claims.

```bash
DD=~/.zclassic-c23
ls "$DD"/blocks/blk*.dat | wc -l          # archive file count only
sqlite3 "$DD"/node.db "SELECT count(*) FROM zslp_tokens;" 2>/dev/null  # projection row count only
```
