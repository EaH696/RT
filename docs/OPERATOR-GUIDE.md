# RT — Operator Usage Guide

HexaLab Technologies · RT agentic penetration-testing appliance

How to run an engagement with RT from the operator console: create an
environment, run assessments, approve gated actions, retest, and produce the
client report. For installing/running the appliance see **DEPLOYMENT.md**.

> ⚠️ **Authorized testing only.** Only scope and scan assets you are
> contractually authorized to test. RT's signed scope refuses out-of-scope
> targets, but you are responsible for what goes into the scope.

---

## 1. The model (read this first)

- **Engagement = one target environment.** Each client/environment is a separate
  engagement with its **own signed scope** (Rules of Engagement), its own
  findings graph, and its own tamper-evident audit chain.
- **Signed scope.** When you create an engagement, RT signs a scope for the
  targets you list. The policy gate and the orchestrator both refuse any target
  outside it.
- **Operator-gated.** Scans and audits run on demand. **Exploitation is gated** —
  exploit/post/destructive tasks wait in the approval queue until you approve
  them, and every approval is written to the audit log under your identity.
- **Everything is auditable.** Engagement init, findings, task creation,
  approvals and conclusions are recorded in an append-only, hash-chained log you
  can verify at any time.

---

## 2. Signing in

1. Open **http://localhost:8080** (the gateway).
2. Paste your **operator token** in the Connect box (from
   `deploy/gateway/CONSOLE_TOKEN.txt`, or whichever token your admin issued you).
3. Your operator identity shows top-left; the engagement dropdown lists the
   engagements your token may see.

The token identifies you to the gateway; approvals are recorded under that
identity.

---

## 3. Creating an engagement (a new environment)

Click **＋ New engagement** and fill in:

| Field | Example |
|---|---|
| **engagement id** | `ACME-2027` (letters, digits, `. _ -`) |
| **objective** | `External + web assessment for ACME` |
| **allowed targets** | `203.0.113.0/24, app.acme.com` (CIDRs or domains/URLs, comma- or line-separated) |
| **excluded targets** | `203.0.113.9/32` (optional) |

**Create** signs a scope for those targets, creates the engagement, and switches
to it. URLs and bare hosts are treated the same (`https://app.acme.com/` =
`app.acme.com`). No CLI, no manual signing.

Switch between engagements any time with the **dropdown**.

---

## 4. Running an assessment

In the **Run assessment** card: pick a **tool**, enter a **target that is in
scope**, add any **args** (`key=value`), and click **Run**. Findings appear in
the list below and feed the report.

| Tool | Covers (JPN SPA) | Target | Args |
|---|---|---|---|
| **nmap** | A2 external PT, A3 internal PT | host / CIDR (e.g. `10.0.0.5`) | `profile=quick\|default\|full`, `ports=80,443` |
| **nuclei** | A4 web application (OWASP/CVE) | web URL/host (e.g. `app.acme.com`) | `severity=critical,high` |
| **lynis** | A6 host OS audit (CIS) | host over SSH | `cred_ref=<key> user=<acct>` |
| **ciscat** | A6/A7 host & DB (CIS Benchmark) | host over SSH/WinRM | `cred_ref=<cert> user=<acct> benchmark=<id>` |

Notes:
- The **signed scope is enforced** — an out-of-scope target is refused before
  anything runs.
- Scans are **non-gated** (read-only probing). Exploitation is not a button — it
  goes through the approval queue (§6).
- **Authenticated audits** (lynis/ciscat) need the tool in the sandbox image and
  credentials provisioned as a `cred_ref` (the secret is mounted in the sandbox;
  never typed into the console). nmap and nuclei ship ready to run.
- Results are deterministic: open ports → `service` findings; web matches and CIS
  failures → `vuln` findings with severity and OWASP/CWE/CVE or benchmark refs.

### Mapping to a full SPA
| Scope item | How |
|---|---|
| A2 External PT | nmap/nuclei on the external engagement's public scope |
| A3 Internal PT | nmap/nuclei on an engagement scoped to the internal range |
| A4 Web app | nuclei against the in-scope web URL |
| A6 Host OS | lynis (or ciscat) over SSH with `cred_ref` |
| A7 Host DB | ciscat against the DB benchmark (add CIS-CAT to the image) |
| Manual PT findings | add via the CLI `rt finding` (§8) |

---

## 5. Findings & the audit badge

The **Engagement** panel shows live counts (findings, tasks, awaiting approval)
and an **audit badge**: green "audit chain verified · N entries" means the
hash-chained log is intact. If it ever shows a break, the log was altered —
investigate before trusting the engagement.

The **Findings** table lists everything discovered: `service`, `vuln`, `cred`,
`loot`, `note`. Vulns carry severity and references.

---

## 6. The approval queue (gated exploitation)

Exploit / post-exploitation / destructive tasks never run automatically. They
appear in **Approval queue — gated tasks awaiting confirmation**. For each:

1. Review the task (tier, target, description).
2. Click **Approve** — you'll confirm, and the action is authorized.
3. The approval is written to the audit log **under your identity** (the gateway
   injects it from your token — a client can't forge who approved).

This is the "operator-gated" core of RT: the model proposes, the operator
disposes, and the audit log proves who approved what.

---

## 7. Retest & report

### Post-assessment retest (A9)
After the client remediates, re-run the same tools with the retest flag so RT
can diff fixed vs still-open. From the orchestrator container:
```bash
docker compose exec orchestrator \
  rt --store /engagements/<ID>/.rt ingest --tool <tool> --report <file> --target <host> --phase post
docker compose exec orchestrator \
  rt --store /engagements/<ID>/.rt postassess
```
The report then gains a **Post-Assessment Verification (A9)** section
(resolved / still-open / new).

### Client report (A16)
Generate the HexaLab-governed report for an engagement:
```bash
docker compose exec orchestrator \
  rt --store /engagements/<ID>/.rt report --client "Client Legal Name" --date "06 January 2027"
```
This prints the full governed Markdown (cover, executive summary, findings
overview, scope & methodology, detailed findings with CVSS/OWASP/CWE,
remediation roadmap, conclusion, disclaimer). Pipe it to a file and convert to
PDF for the client. *(Report generation is CLI today; a console "Download
report" button is a planned addition.)*

---

## 8. CLI reference (power users)

Everything the console does maps to the `rt` CLI inside the orchestrator
container (`docker compose exec orchestrator rt ...`):

| Task | Command |
|---|---|
| New signed scope | `rt scope new … && rt scope sign …` |
| New engagement | `rt --store /engagements/<ID>/.rt init --engagement <ID> --objective "…" --scope <scope.json>` |
| Run + ingest a scan | `rt --store … assess --tool <t> --target <x> -a k=v --sandbox http://sandbox:8800` |
| Ingest a saved report | `rt --store … ingest --tool <t> --report <file> --target <x> [--phase post]` |
| Add a manual finding | `rt --store … finding "desc" -k vuln --target <x> -d severity=high -d cvss=9.8 …` |
| Approve a gated task | `rt --store … confirm <task_id> --operator <you>` |
| Retest diff (A9) | `rt --store … postassess` |
| Client report (A16) | `rt --store … report --client "…"` |
| Verify the audit log | `rt --store … audit verify` |

---

## 9. Golden rules

1. **Scope is the contract.** Only add targets you're authorized to test; RT
   enforces it, but you own what's in it.
2. **Approve deliberately.** Every approval is you, on the record, authorizing
   offensive action.
3. **One engagement per environment.** Don't repoint an engagement at a new
   target — create a new one.
4. **The audit chain is evidence.** Keep it green; it's the client-facing proof
   of what was done and who approved it.

---

_HexaLab Technologies (202503076391 / 003710641-P) · Governing law: Malaysia
(Computer Crimes Act 1997; PDPA 2010). RT is for authorized security testing
only._
