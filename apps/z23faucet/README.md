/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */

# Z23 Public Testnet Faucet

A standalone C23 HTTP faucet for ZClassic testnet and regtest. It uses the local node's wallet through JSON-RPC and serves its HTML, CSS, and JavaScript directly from the binary.

## Build and test

Linux with a C23-capable GCC or Clang:

```sh
cd apps/z23faucet
make CC=gcc
make test
```

Windows with MSYS2 UCRT64 and MinGW GNU Make, from the repository root in PowerShell:

```powershell
& C:/msys64/ucrt64/bin/mingw32-make.exe -C apps/z23faucet CC=C:/msys64/ucrt64/bin/gcc.exe test
```

The binaries are `build/z23-faucet` and `build/z23-faucet-test` (`.exe` on Windows). `z23-faucet --self-test` runs the same offline tests as the standalone test runner.

## Run

Start a synced testnet node with a dedicated, funded test wallet. Pass the directory containing its RPC cookie and keep the faucet state in a separate private, persistent directory.

```sh
./build/z23-faucet --datadir /path/to/testnet --rpc-port 18232 --state-dir ./faucet-state
```

Open `http://127.0.0.1:18080`. Windows uses `./build/z23-faucet.exe` and Windows paths. `--conf FILE` reads `rpcuser` and `rpcpassword`. A complete `--rpc-user` and `--rpc-pass` pair takes precedence over `--conf`, which takes precedence over `--datadir/.cookie`. Prefer cookie or config authentication because command-line credentials can be visible to local inspection. Restart the faucet when its RPC cookie rotates.

Set `--bind` and `--port` for the HTTP listener. The API exposes `GET /status` and `POST /drip`. Post `{"address":"tm..."}` or `address=tm...`. Requests use a decimal amount of 0.1 ZCT by default. The faucet applies 600-second address and 120-second IP cooldowns and a 500 ZCT rolling 24-hour payout budget. See `--help` for overrides. Transparent payouts use `sendtoaddress`. Sapling payouts use `z_sendmany` from a confirmed funded wallet address. The status balance comes from `getbalance`, which reports the transparent wallet balance on Z23.

## Expiry and operation

- **Mainnet refusal.** The faucet starts and sends only when `getblockchaininfo` reports exactly `test` or `regtest`. It checks again before a payout. It accepts only the specified testnet address formats and relies on the node for address checksum validation. Keep RPC loopback-only and use a dedicated test wallet with separate credentials.
- **30-day self-destruct.** The first state initialization saves the absolute launch and expiry timestamps. `--ttl-days` can shorten the first lifetime. Restarts reuse the saved deadline. At expiry the faucet stops listening, wipes its in-memory RPC credentials, and writes `faucet_destroyed.flag`, which prevents startup in that state directory. A drip handler that observes expiry responds with `410 Gone` before shutdown. The node can finish operations it accepted before expiry. Keep the machine clock accurate and preserve the state directory across restarts.
- **Rate state.** The faucet persists a reservation before dispatching a payout. A payout with an uncertain outcome continues to count against the limit, including after a restart. The browser and status API show the most recent transaction IDs reported by the node. Restrict access to the local state directory, which stores rate-limit identifiers.
- **Public HTTP.** Use a TLS reverse proxy with connection and request limits for internet exposure. IP cooldowns use the TCP peer address. Clients behind one proxy share that proxy's IP cooldown. Set `--ip-cooldown` for that deployment and enforce per-client limits at the proxy if needed. Keep the node RPC endpoint private.
