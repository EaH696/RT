# RT — Deployment Guide

HexaLab Technologies · RT agentic penetration-testing appliance

This guide covers deploying RT as a self-hosted appliance with Docker Compose:
the services, how to bring them up, configure them, update them, and harden them
for a real engagement. For day-to-day operator use (creating engagements, running
scans, approvals, reports) see **OPERATOR-GUIDE.md**.

> ⚠️ **Authorized testing only.** RT must be pointed only at assets you are
> contractually authorized to test. The signed scope enforces this, but the
> operator is responsible for what goes into that scope.

---

## 1. What gets deployed

RT is four services behind one web entry point:

| Service | Port | Role |
|---|---|---|
| **gateway** | 8080 | The web entry point. Serves the operator console, authenticates operators by token, and routes to the orchestrator. The only port a browser touches. |
| **orchestrator** | (internal 8070) | The Python core + console API. Serves every engagement, creates new ones, runs scans through the sandbox, and holds the engagement graph + hash-chained audit log. |
| **policy-gate** | 8700 | The signed-scope authority. Refuses to start on an unsigned/untrusted scope. |
| **sandbox** | 8800 | Runs the actual tools (nmap, nuclei, lynis) in a controlled runtime. |

A one-shot **provision** container runs first on a fresh deployment: it signs a
demo scope and mints a console token, then exits. Everything else waits for it.

```
browser ──▶ gateway (8080, auth + console) ──▶ orchestrator (8070, console API + graph)
                                                      │
                                                      ├─▶ sandbox (8800) ──▶ tools (nmap/nuclei/lynis)
                                                      └─▶ policy-gate (8700, signed scope)
```

---

## 2. Prerequisites

- **Docker Desktop** (Windows/macOS) or Docker Engine + Compose v2 (Linux),
  running, with internet access for the first build (it pulls base images and
  compiles the Go services + nuclei).
- The RT repository checked out locally.
- ~3–4 GB free disk for images and nuclei templates.

---

## 3. Quick start

```bash
cd deploy
docker compose up --build
```

On first run the **provision** step signs a demo scope and writes a console
token. Read it:

```bash
cat gateway/CONSOLE_TOKEN.txt
```

Then open **http://localhost:8080**, paste that token into the console's
**Connect** box. You'll land in the demo engagement **JPN-SPA-2026**.

> On Windows, double-clicking **`deploy/run.bat`** does the same thing
> (`docker compose up -d --build --force-recreate`) and writes build output to
> `deploy/compose.log`.

The first build is slow (Go toolchain + nuclei + templates); subsequent builds
are cached and fast.

---

## 4. What the deployment contains

```
deploy/
  docker-compose.yml        the four services + provision
  provision.sh              one-shot: signs demo scope, mints console token
  orchestrator/entrypoint.sh seeds the demo engagement, runs the console API
  scope/                    signed scope.json + trust.json + operator.key   (git-ignored)
  gateway/
    registry.example.json   legacy per-engagement registry (unused in multi mode)
    tokens.json             operator bearer tokens                          (git-ignored)
    CONSOLE_TOKEN.txt        the demo token, for convenience                (git-ignored)
  engagements/              per-engagement stores + signed scopes           (git-ignored)
  seed/                     demo findings used on first boot
  creds/                    mounted secrets dir for authenticated scans (cred_ref)
```

Nothing under `scope/`, `gateway/tokens.json`, `engagements/`, or the console
token is committed to git — it's generated locally on first `up`.

---

## 5. Configuration

### Operator tokens
`deploy/gateway/tokens.json` is a list of bearer tokens:
```json
[ { "token": "rt_...long-random...", "operator": "esmadi@hexalab.my", "engagements": ["*"] } ]
```
- `operator` is the identity recorded in the audit log on every approval.
- `engagements` is `["*"]` (all) or a list of engagement ids the token may see.
- **Rotate the demo token before any real use.** Generate one with
  `python -c "import secrets;print('rt_'+secrets.token_urlsafe(24))"`.

### Scope & trust
The policy-gate starts only if `scope/scope.json` is signed by a key in
`scope/trust.json` (a JSON array of operator public-key hex). The provisioner
creates a demo set; to use your own:
```bash
rt scope new --engagement <ID> --allow <cidr/domain> --exclude <...> --file scope.json
rt keygen --out operator
rt scope sign --operator <you@hexalab.my> --key operator.key --file scope.json
# put operator.pub's hex into scope/trust.json as ["<hex>"]
```
In normal operation operators create engagements **from the console** (which
signs scopes automatically with the mounted operator key) — this manual path is
only for the appliance's own bootstrap scope.

### Sandbox tools
The sandbox image ships **nmap**, **nuclei** (+ templates), and **lynis**.
**CIS-CAT** (A7) is license-gated and must be added to `sandbox/Dockerfile`
yourself. Authenticated scans (lynis/ciscat) read their key/cert from the
mounted `creds/` dir via a `cred_ref` handle — the secret value never appears in
arguments, findings, or logs.

---

## 6. Updating a running deployment

When you change code or the console:

```bash
cd deploy
docker compose up -d --build --force-recreate
```
`--force-recreate` is important: **the gateway reads the console HTML once at
startup**, so a console change isn't served until the gateway container is
recreated. `run.bat` already includes this flag.

Reload the browser with **Ctrl/Cmd+F5** to beat the browser cache.

---

## 7. Stopping & resetting

```bash
docker compose down            # stop the stack (keeps engagements on disk)
rm -rf engagements/*           # wipe all engagement graphs (re-seeds the demo on next up)
rm -rf scope/* gateway/tokens.json gateway/CONSOLE_TOKEN.txt   # re-provision from scratch
```

Engagement data lives in `deploy/engagements/` on the host, so it survives
`down`/`up`.

---

## 8. Production hardening

The compose file is a **development stand-in**. Before a real engagement:

1. **Gateway TLS.** Add `-tls-cert`/`-tls-key` to the gateway command and mount
   the cert/key. Never serve the console over plain HTTP outside localhost.
2. **Rotate tokens.** Replace the demo token; give each operator a scoped token.
3. **Pinned sandbox runtime.** The dev sandbox runs tools in-process
   (`-dev`, egress not pinned). In production run it under a pinned
   gVisor/Firecracker runtime whose only network route is the policy-gate
   egress proxy (see `docs/EGRESS.md`). Drop the `-dev` flag.
4. **Scope.** Replace the demo scope with your signed engagement scope; keep
   `operator.key` off the box or in a secrets manager / HSM (see
   `docs/SIGNING.md`).
5. **Secrets.** Never commit `tokens.json`, `scope/`, or `engagements/`. Mount
   authenticated-scan credentials into `creds/` read-only.
6. **Persistence & audit.** For scale, move the graph to Postgres/Neo4j; the
   hash-chained audit log already supports a Postgres backend.

---

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `docker: command not found` | Docker Desktop not installed or not on PATH; install it and open a new terminal. |
| `docker version` shows client but server errors | Docker Desktop engine not started — wait for "Engine running". |
| Build fails: `requires go >= 1.26` | Handled — the sandbox build uses `GOTOOLCHAIN=auto`; ensure the build host has internet to fetch the toolchain. |
| Console change not showing | The gateway caches the console at startup — rebuild with `--force-recreate` and Ctrl+F5. |
| `localhost:8080` refused | Stack not up, or still building — check `compose.log` / `docker compose ps`. |
| Scan says "OUT OF SCOPE" | The target isn't in that engagement's signed scope — correct the scope or the target (URLs and bare hosts are normalized to the same host). |
| `nuclei not installed` at scan time | The nuclei build fell back to a stub (no network at build) — rebuild with internet available. |

Check container logs any time: `docker compose logs -f gateway` (or
`orchestrator`, `sandbox`, `policy-gate`).

---

_HexaLab Technologies (202503076391 / 003710641-P) · Governing law: Malaysia
(Computer Crimes Act 1997; PDPA 2010). RT is for authorized security testing
only._
