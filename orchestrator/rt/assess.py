"""
rt.assess — the closed loop for authenticated host assessment.

Ties the three pieces together so A6/A7 run hands-off:

    sandbox ToolRunner.run(tool, target)      (rt.transport)
        -> ToolResult.stdout (the machine-readable report)
        -> rt.parsers.parse_report(...)        (typed finding specs)
        -> Store.add_finding(...)              (into the engagement graph)

The client is injected so this is unit-testable without a live sandbox. Any
tool whose output rt.parsers understands (ciscat, lynis) is ingested; others
return their result for the caller to handle.
"""
from __future__ import annotations

from dataclasses import dataclass

from . import parsers
from .store import Store


@dataclass
class AssessResult:
    tool: str
    target: str
    exit_code: int
    findings_added: int
    vulns: int
    notes: int
    raw_stdout: str


def run_and_ingest(
    store: Store,
    client,
    *,
    tool: str,
    target: str,
    args: dict | None = None,
    tier: str = "analysis",
    confirmed: bool = False,
    timeout_seconds: int = 900,
) -> AssessResult:
    """Run one tool via the sandbox and ingest its report into the graph."""
    store.require()
    res = client.run(tool=tool, target=target, args=args or {}, tier=tier,
                     confirmed=confirmed, timeout_seconds=timeout_seconds)
    if res.err:
        raise RuntimeError(f"sandbox refused/failed {tool} on {target}: {res.err}")

    specs = ingest_output(store, tool=tool, stdout=res.stdout, target=target)
    vulns = sum(1 for s in specs if s["kind"] == "vuln")
    return AssessResult(
        tool=tool, target=target, exit_code=res.exit_code,
        findings_added=len(specs), vulns=vulns, notes=len(specs) - vulns,
        raw_stdout=res.stdout,
    )


def ingest_output(store: Store, *, tool: str, stdout: str, target: str | None) -> list[dict]:
    """Parse already-captured tool stdout and write findings. Shared by
    `rt assess` (live) and `rt ingest` (a saved/streamed report)."""
    specs = parsers.parse_report(tool, stdout, target=target)
    for spec in specs:
        store.add_finding(
            spec["description"], creator=tool, kind=spec["kind"],
            data=spec.get("data") or {}, target=spec.get("target") or target,
            title=spec.get("title"), doc=spec.get("doc"),
        )
    return specs
