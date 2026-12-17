# RT — Docker deployment (self-hosted appliance, dev stand-in)

Brings up the full RT stack with Docker Compose and serves the operator console
at **http://localhost:8080**.

> ⚠️ Development stand-in. The sandbox runs the in-process `LocalRuntime`
> (egress is **not** truly pinned) and the gateway serves plain HTTP. For a real
> engagement, run the sandbox under a pinned microVM runtime and give the
> gateway TLS (see `docs/EGRESS.md`).

## Prerequisites
- Docker Desktop (or Docker Engine) with Compose v2.
- This repository checked out locally.

## Services
| Service | Port | Role |
|---|---|---|
| `gateway` | 8080 | authenticated edge: serves the console, token auth, engagement routing |
| `orchestrator` | (internal 8070) | seeds a demo engagement, runs `rt serve` (console API) |
| `policy-gate` | 8700 | signed-scope authority; refuses to start on an untrusted/invalid scope |
| `sandbox` | 8800 | tool-execution ToolRunner (`/run`) |

## Quick start
```bash
cd deploy
docker compose up --build
```
On first run a one-shot **provision** step signs a demo scope and mints a console
token (all into git-ignored volumes), then the stack starts. Read the token:
```bash
cat gateway/CONSOLE_TOKEN.txt
```
Open **http://localhost:8080**, paste that token into the console's **Connect**
box, and you'll see the demo engagement **JPN-SPA-2026** with its findings, the
approval queue, and the audit badge.

> The provisioner writes `scope/scope.json` + `scope/trust.json` (signed demo
> scope) and `gateway/tokens.json`. To test against your own ranges, delete
> `scope/*` and re-run, or `rt scope new … && rt scope sign …` yourself. None of
> these are committed — they're created locally on first `up`.

## Stopping / resetting
```bash
docker compose down          # stop
rm -rf engagements/*         # wipe the demo engagement graph (re-seeds on next up)
```

## What's a demo vs real
- `gateway/tokens.json` — **rotate** before any real use; never commit it.
- `scope/*` — replace the demo scope with your signed engagement scope.
- `sandbox` — swap `-dev` for a pinned runtime image; drop the `-dev` flag.
- `gateway` — add `-tls-cert`/`-tls-key` and serve HTTPS.
