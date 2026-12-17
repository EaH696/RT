"""
rt.console_multi — multi-engagement console backend.

`rt serve` backs ONE engagement. This serves MANY from an engagements root
directory, and lets the operator create a new engagement (new target
environment) from the console instead of running the CLI each time:

    GET  /healthz
    GET  /api/engagements                      -> {"engagements": [id, ...]}
    POST /api/engagements                       -> create: sign scope + init store
         body {engagement_id, objective, allowed:[...], excluded:[...], max_rps?}
    GET  /engagements/<id>/api/engagement|graph|approvals|audit/verify
    POST /engagements/<id>/api/approve          -> confirm_task

Each engagement lives at <root>/<id>/ with its own .rt/ store and scope.json,
signed by the appliance operator key (mounted, never exposed). The Go gateway
fronts this with auth/TLS and injects the operator on approvals; this binds
loopback and must not be exposed directly.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from urllib.parse import urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .assess import run_and_ingest
from .audit import open_audit
from .parsers import PARSERS
from .scope import Scope
from .serve import _project_summary
from .store import Store, awaiting_confirmation, RTError
from .transport import ToolRunnerClient, TransportError

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

# tool -> risk tier for a console-launched scan. All non-gated (scans/audits);
# exploitation stays on the task/approval flow, never a one-click button.
_TOOL_TIER = {"nmap": "recon", "nuclei": "enum", "lynis": "analysis", "ciscat": "analysis"}


def _host(s) -> str:
    """Normalize a scope entry or scan target to a bare host: strip scheme,
    path, port and trailing dot, so 'https://app.x/' and 'app.x' are the same."""
    s = str(s).strip()
    if "://" in s:
        parts = urlsplit(s)
        s = parts.netloc or parts.path
    s = s.split("/")[0]            # drop any path
    if s.count(":") == 1:          # drop :port (but leave IPv6 alone)
        s = s.split(":")[0]
    return s.strip().rstrip(".")


def _split_targets(items):
    """Sort raw scope entries into CIDRs and domains (domains normalized to host)."""
    cidrs, domains = [], []
    for raw in items or []:
        s = str(raw).strip()
        if not s:
            continue
        try:
            ipaddress.ip_network(s, strict=False)
            cidrs.append(s)
        except ValueError:
            h = _host(s)
            if h:
                domains.append(h)
    return cidrs, domains


class Engagements:
    """Manages the engagements under a root dir and signs new scopes."""

    def __init__(self, root: Path, operator: str, operator_key_hex: str | None,
                 sandbox_url: str = "http://sandbox:8800"):
        self.root = Path(root)
        self.operator = operator
        self.key = operator_key_hex
        self.sandbox_url = sandbox_url
        self.root.mkdir(parents=True, exist_ok=True)

    def ids(self) -> list[str]:
        return sorted(d.name for d in self.root.iterdir()
                      if (d / ".rt" / "engagement.json").exists())

    def store(self, eid: str) -> Store:
        sdir = self.root / eid / ".rt"
        return Store(sdir, audit=open_audit(str(sdir / "audit.db")))

    def create(self, *, engagement_id: str, objective: str,
               allowed, excluded, max_rps: int = 50) -> str:
        eid = str(engagement_id).strip()
        if not _ID_RE.match(eid):
            raise RTError("invalid engagement id (use letters, digits, . _ - ; max 64)")
        if (self.root / eid / ".rt" / "engagement.json").exists():
            raise RTError(f"engagement {eid!r} already exists")
        if not self.key:
            raise RTError("no operator signing key configured; cannot create engagements")
        a_cidrs, a_domains = _split_targets(allowed)
        e_cidrs, e_domains = _split_targets(excluded)
        if not a_cidrs and not a_domains:
            raise RTError("at least one allowed target (CIDR or domain) is required")
        scope = Scope(engagement_id=eid, allowed_cidrs=a_cidrs, allowed_domains=a_domains,
                      excluded_cidrs=e_cidrs, excluded_domains=e_domains, max_rps=int(max_rps or 50))
        scope.sign(self.operator, self.key)
        (self.root / eid).mkdir(parents=True, exist_ok=True)
        scope_path = self.root / eid / "scope.json"
        scope.save(scope_path)
        self.store(eid).init(engagement_id=eid, objective=str(objective or ""),
                             scope_ref=str(scope_path))
        return eid

    def assess(self, eid: str, *, tool: str, target: str, args: dict):
        """Run a scan through the sandbox for one engagement and ingest findings.
        Enforces the engagement's signed scope before dispatching."""
        if eid not in self.ids():
            raise RTError("unknown engagement")
        tool = str(tool).strip()
        if tool not in PARSERS:
            raise RTError(f"tool {tool!r} is not supported from the console "
                          f"(have: {', '.join(sorted(PARSERS))})")
        target = str(target).strip()
        if not target:
            raise RTError("a target is required")
        store = self.store(eid)
        store.require()
        # Logical scope enforcement: refuse an out-of-scope target up front,
        # independent of the sandbox gate.
        scope_ref = store.load_project().get("scope_ref")
        if scope_ref and Path(scope_ref).exists():
            sc = Scope.load(scope_ref)
            # Check the raw target and its normalized host, so a URL target
            # matches a bare-domain scope (and vice versa).
            if not (sc.permits(target) or sc.permits(_host(target))):
                raise RTError(f"target {target} is OUT OF SCOPE for {eid}")
        client = ToolRunnerClient(self.sandbox_url)
        return run_and_ingest(store, client, tool=tool, target=target,
                              args=args or {}, tier=_TOOL_TIER.get(tool, "recon"))


def make_handler(eng: Engagements):
    class Handler(BaseHTTPRequestHandler):
        server_version = "rt-console-multi/0.1"

        def _send(self, code, payload):
            body = (payload if isinstance(payload, (bytes, bytearray))
                    else json.dumps(payload).encode("utf-8"))
            self.send_response(code)
            self.send_header("Content-Type",
                             "text/plain" if isinstance(payload, (bytes, bytearray)) else "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

        def _eng_base(self, path):
            if path.startswith("/engagements/"):
                rest = path[len("/engagements/"):]
                if "/" in rest:
                    eid, sub = rest.split("/", 1)
                    return eid, "/" + sub
            return None, None

        def do_GET(self):
            try:
                if self.path == "/healthz":
                    return self._send(200, b"ok")
                if self.path == "/api/engagements":
                    return self._send(200, {"engagements": eng.ids()})
                eid, sub = self._eng_base(self.path)
                if eid is not None:
                    if eid not in eng.ids():
                        return self._send(404, {"error": "unknown engagement"})
                    store = eng.store(eid)
                    store.require()
                    if sub == "/api/engagement":
                        return self._send(200, _project_summary(store))
                    if sub == "/api/graph":
                        return self._send(200, {"findings": store.list_findings(),
                                                "tasks": store.list_tasks()})
                    if sub == "/api/approvals":
                        return self._send(200, awaiting_confirmation(store))
                    if sub == "/api/audit/verify":
                        if store.audit is None:
                            return self._send(200, {"ok": None, "reason": "no audit sink"})
                        ok, broken, reason = store.audit.verify()
                        return self._send(200, {"ok": ok, "first_broken_seq": broken,
                                                "reason": reason, "entries": len(store.audit.entries())})
                return self._send(404, {"error": "not found"})
            except Exception as e:
                return self._send(500, {"error": str(e)})

        def _body(self):
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw or b"{}")

        def do_POST(self):
            try:
                if self.path == "/api/engagements":
                    b = self._body()
                    eid = eng.create(
                        engagement_id=b.get("engagement_id", ""),
                        objective=b.get("objective", ""),
                        allowed=b.get("allowed", []), excluded=b.get("excluded", []),
                        max_rps=b.get("max_rps", 50))
                    return self._send(201, {"engagement_id": eid})
                eid, sub = self._eng_base(self.path)
                if eid is not None and sub == "/api/assess":
                    b = self._body()
                    try:
                        r = eng.assess(eid, tool=b.get("tool", ""), target=b.get("target", ""),
                                       args=b.get("args") or {})
                    except TransportError as e:
                        return self._send(502, {"error": f"sandbox: {e}"})
                    return self._send(200, {"tool": r.tool, "target": r.target,
                                            "exit_code": r.exit_code, "findings_added": r.findings_added,
                                            "vulns": r.vulns, "notes": r.notes})
                if eid is not None and sub == "/api/approve":
                    if eid not in eng.ids():
                        return self._send(404, {"error": "unknown engagement"})
                    b = self._body()
                    task_id = str(b.get("task_id", "")).strip()
                    operator = str(b.get("operator", "")).strip()
                    if not task_id or not operator:
                        return self._send(400, {"error": "task_id and operator are required"})
                    task = eng.store(eid).confirm_task(task_id, operator=operator)
                    return self._send(200, {"confirmed": task["id"], "confirmed_by": task["confirmed_by"]})
                return self._send(404, {"error": "not found"})
            except RTError as e:
                return self._send(409, {"error": str(e)})
            except (ValueError, json.JSONDecodeError):
                return self._send(400, {"error": "invalid JSON body"})
            except Exception as e:
                return self._send(500, {"error": str(e)})

    return Handler


def serve_multi(root, host="127.0.0.1", port=8070, *, operator="operator",
                operator_key_hex=None, sandbox_url=None) -> None:
    sandbox_url = sandbox_url or os.environ.get("RT_SANDBOX", "http://sandbox:8800")
    eng = Engagements(Path(root), operator, operator_key_hex, sandbox_url=sandbox_url)
    httpd = ThreadingHTTPServer((host, port), make_handler(eng))
    print(f"rt serve-multi: console API on http://{host}:{port} "
          f"({len(eng.ids())} engagement(s) under {root})")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        httpd.shutdown()
