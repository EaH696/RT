"""
rt.transport — the orchestrator's client for the Go sandbox ToolRunner.

The sandbox (sandbox/server.go) exposes POST /run (ToolRequest -> ToolResult)
over HTTP+JSON. This is the Python half of that seam: dependency-free (urllib),
so the appliance core stays stdlib-only. When gRPC stubs are generated, only
this file changes — callers depend on ToolRunnerClient.run(), not the wire.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass


class TransportError(Exception):
    pass


@dataclass
class ToolResult:
    exit_code: int = 0
    stdout: str = ""
    stderr: str = ""
    err: str = ""


class ToolRunnerClient:
    """Thin client for the sandbox ToolRunner HTTP service."""

    def __init__(self, base_url: str, *, timeout: int = 900):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def run(self, *, tool: str, target: str, args: dict | None = None,
            tier: str = "analysis", confirmed: bool = False,
            timeout_seconds: int = 900) -> ToolResult:
        payload = json.dumps({
            "tool": tool, "target": target, "args": args or {},
            "tier": tier, "confirmed": confirmed, "timeout_seconds": timeout_seconds,
        }).encode("utf-8")
        req = urllib.request.Request(
            self.base_url + "/run", data=payload,
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            # The sandbox returns a ToolResult with .err on a refusal (409).
            try:
                body = json.loads(e.read() or b"{}")
            except Exception:
                raise TransportError(f"sandbox HTTP {e.code}: {e.reason}") from e
            raise TransportError(body.get("err") or f"sandbox HTTP {e.code}")
        except urllib.error.URLError as e:
            raise TransportError(f"cannot reach sandbox at {self.base_url}: {e.reason}") from e
        return ToolResult(
            exit_code=int(body.get("exit_code", 0)),
            stdout=body.get("stdout", ""),
            stderr=body.get("stderr", ""),
            err=body.get("err", ""),
        )
